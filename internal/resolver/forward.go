package resolver

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/miekg/dns"
)

// Forwarder sends queries to upstream servers in order, failing over on
// network errors and SERVFAIL. Truncated UDP replies are retried over TCP.
type Forwarder struct {
	Upstreams []string      // host:port
	Timeout   time.Duration // per-upstream; default 3s
}

func (f *Forwarder) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if len(f.Upstreams) == 0 {
		return nil, errors.New("forwarder: no upstreams configured")
	}
	var lastResp *dns.Msg
	var lastErr error
	for _, up := range f.Upstreams {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := f.exchange(ctx, up, q)
		if err != nil {
			lastErr = fmt.Errorf("upstream %s: %w", up, err)
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure {
			lastResp = resp
			continue
		}
		return resp, nil
	}
	if lastResp != nil {
		return lastResp, nil
	}
	return nil, lastErr
}

func (f *Forwarder) exchange(ctx context.Context, addr string, q *dns.Msg) (*dns.Msg, error) {
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	c := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := c.ExchangeContext(ctx, q.Copy(), addr)
	if err == nil && resp.Truncated {
		c = &dns.Client{Net: "tcp", Timeout: timeout}
		resp, _, err = c.ExchangeContext(ctx, q.Copy(), addr)
	}
	return resp, err
}
