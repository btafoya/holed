package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/querylog"
	"github.com/btafoya/holed/internal/resolver"
)

type fn func(*dns.Msg) (*dns.Msg, error)

func (f fn) Resolve(_ context.Context, q *dns.Msg) (*dns.Msg, error) { return f(q) }

func okAnswer(q *dns.Msg, ttl int, ad bool) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.AuthenticatedData = ad
	rr, _ := dns.NewRR(fmt.Sprintf("%s %d A 192.0.2.1", q.Question[0].Name, ttl))
	m.Answer = []dns.RR{rr}
	return m
}

func askH(h *Handler, name string) (*dns.Msg, outcome) {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	return h.handle(netip.Addr{}, q)
}

func TestDNSSECOutcomeInQueryLog(t *testing.T) {
	nta := &resolver.NTA{}
	nta.Set(map[string]time.Time{"skipped.example.": {}})
	bogus := fn(func(q *dns.Msg) (*dns.Msg, error) {
		switch q.Question[0].Name {
		case "secure.example.":
			return okAnswer(q, 60, true), nil
		case "bogus.example.":
			return nil, fmt.Errorf("dnssec: %w", resolver.ErrBogus)
		}
		return okAnswer(q, 60, false), nil
	})
	h := &Handler{Resolver: bogus, DNSSEC: true, NTA: nta}
	for name, want := range map[string]int{
		"secure.example.":  querylog.DNSSECSecure,
		"plain.example.":   querylog.DNSSECInsecure,
		"skipped.example.": querylog.DNSSECSkipped,
		"bogus.example.":   querylog.DNSSECBogus,
	} {
		resp, out := askH(h, name)
		if out.dnssec != want {
			t.Errorf("%s: dnssec=%d want %d", name, out.dnssec, want)
		}
		if name == "bogus.example." && (resp.Rcode != dns.RcodeServerFailure || out.status != querylog.Failed) {
			t.Errorf("bogus must SERVFAIL: rcode=%d status=%d", resp.Rcode, out.status)
		}
	}
	h.DNSSEC = false
	if _, out := askH(h, "plain.example."); out.dnssec != querylog.DNSSECNone {
		t.Errorf("validation off: dnssec=%d", out.dnssec)
	}
}

func TestServeStaleWhenResolutionFails(t *testing.T) {
	var down atomic.Bool
	r := fn(func(q *dns.Msg) (*dns.Msg, error) {
		if down.Load() {
			return nil, errors.New("network unreachable")
		}
		return okAnswer(q, 1, false), nil
	})
	h := &Handler{Resolver: r, Cache: cache.New(cache.Config{Size: 10, StaleWindow: time.Hour})}
	if _, out := askH(h, "stale.example."); out.status != querylog.Forwarded {
		t.Fatalf("first lookup status %d", out.status)
	}
	time.Sleep(1100 * time.Millisecond) // TTL 1s elapses
	down.Store(true)
	resp, out := askH(h, "stale.example.")
	if out.status != querylog.Stale || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Answer[0].Header().Ttl != cache.StaleTTL {
		t.Fatalf("stale: status=%d resp=%v", out.status, resp)
	}
	if _, out := askH(h, "never-seen.example."); out.status != querylog.Failed {
		t.Fatalf("uncached name must fail, status=%d", out.status)
	}
}

func TestBogusIsNeverServedStale(t *testing.T) {
	var bad atomic.Bool
	r := fn(func(q *dns.Msg) (*dns.Msg, error) {
		if bad.Load() {
			return nil, fmt.Errorf("x: %w", resolver.ErrBogus)
		}
		return okAnswer(q, 1, true), nil
	})
	h := &Handler{Resolver: r, DNSSEC: true, Cache: cache.New(cache.Config{Size: 10, StaleWindow: time.Hour})}
	askH(h, "b.example.")
	time.Sleep(1100 * time.Millisecond)
	bad.Store(true)
	if _, out := askH(h, "b.example."); out.status != querylog.Failed || out.dnssec != querylog.DNSSECBogus {
		t.Fatalf("bogus served stale: %+v", out)
	}
}
