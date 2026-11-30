// Package server wires the DNS listeners to the query pipeline.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/filter"
	"github.com/btafoya/holed/internal/localdns"
	"github.com/btafoya/holed/internal/querylog"
	"github.com/btafoya/holed/internal/resolver"
)

// Handler is the query pipeline: validate, local records, filter, cache,
// resolve, cache store, then CNAME-target inspection. Local records are
// answered before the filter, so local names are never blocked.
type Handler struct {
	Resolver resolver.Resolver
	Cache    *cache.Cache
	Local    *localdns.Zone // nil disables local records
	Filter   *filter.Filter // nil disables blocking
	Block    Blocker
	Log      *slog.Logger
	Queries  *querylog.Logger // nil disables query logging
	Timeout  time.Duration    // overall per-query deadline; default 10s
	// DNSSEC says validation is on, so answers without AD count as insecure;
	// NTA names are logged as skipped. Both only feed the query log.
	DNSSEC bool
	NTA    *resolver.NTA
	// Allow limits clients to these prefixes; empty allows all.
	Allow []netip.Prefix

	flight  singleflight.Group
	semOnce sync.Once
	sem     chan struct{} // bounds background prefetches
}

// how lookup obtained its answer
const (
	fresh = iota
	fromCache
	stale
)

func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	client := clientAddr(w.RemoteAddr())
	resp, out := h.handle(client, r)
	h.record(start, client, r, resp, out)
	if w.RemoteAddr().Network() == "udp" {
		size := dns.MinMsgSize
		if o := r.IsEdns0(); o != nil && int(o.UDPSize()) > size {
			size = int(o.UDPSize())
		}
		resp.Truncate(size)
	}
	if err := w.WriteMsg(resp); err != nil && h.Log != nil {
		h.Log.Debug("write response", "err", err)
	}
}

func clientAddr(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// outcome describes how a query was answered, for the query log.
type outcome struct {
	status int
	reason filter.Reason
	listID int64
	dnssec int // querylog.DNSSEC*
}

func (h *Handler) record(start time.Time, client netip.Addr, r, resp *dns.Msg, out outcome) {
	if h.Queries == nil || len(r.Question) != 1 {
		return
	}
	if out.status == querylog.Failed && resp.Rcode == dns.RcodeRefused {
		return // ACL refusals: scanners would flood the log
	}
	q := r.Question[0]
	h.Queries.Record(querylog.Entry{
		TS: start, Client: client.String(), Domain: filter.Normalize(q.Name), QType: q.Qtype,
		Status: out.status, Reason: int(out.reason), ListID: out.listID, Rcode: resp.Rcode, DNSSEC: out.dnssec,
		ReplyMs: float64(time.Since(start).Microseconds()) / 1000,
	})
}

func (h *Handler) allowed(client netip.Addr) bool {
	if len(h.Allow) == 0 {
		return true
	}
	for _, p := range h.Allow {
		if p.Contains(client) {
			return true
		}
	}
	return false
}

func (h *Handler) handle(client netip.Addr, r *dns.Msg) (*dns.Msg, outcome) {
	if !h.allowed(client) {
		return reply(r, dns.RcodeRefused), outcome{status: querylog.Failed}
	}
	if r.Opcode != dns.OpcodeQuery {
		return reply(r, dns.RcodeNotImplemented), outcome{status: querylog.Failed}
	}
	if len(r.Question) != 1 {
		return reply(r, dns.RcodeFormatError), outcome{status: querylog.Failed}
	}

	if ans, ok := h.Local.Lookup(r.Question[0]); ok {
		return h.localReply(client, r, ans)
	}

	dec := h.Filter.Decide(client, r.Question[0].Name)
	if dec.Blocked {
		return h.Block.Reply(r), outcome{status: querylog.Blocked, reason: dec.Reason, listID: dec.ID}
	}

	resp, how, err := h.lookup(r)
	if err != nil {
		if h.Log != nil {
			h.Log.Warn("resolve failed", "name", r.Question[0].Name, "err", err)
		}
		out := outcome{status: querylog.Failed}
		if errors.Is(err, resolver.ErrBogus) {
			out.dnssec = querylog.DNSSECBogus
		}
		return reply(r, dns.RcodeServerFailure), out
	}

	// Deep inspection: block if any CNAME target is itself blocked, unless
	// the queried name was explicitly allowed.
	if h.Filter != nil && !dec.Allowed() {
		for _, rr := range resp.Answer {
			if cn, ok := rr.(*dns.CNAME); ok && h.Filter.Decide(client, cn.Target).Blocked {
				return h.Block.Reply(r), outcome{status: querylog.Blocked, reason: filter.ReasonCNAME}
			}
		}
	}

	resp.Id = r.Id
	resp.Question = r.Question
	resp.RecursionAvailable = true
	status := querylog.Forwarded
	switch how {
	case fromCache:
		status = querylog.Cached
	case stale:
		status = querylog.Stale
	}
	out := outcome{status: status}
	if dec.Reason == filter.ReasonExempt {
		out.reason = dec.Reason
	}
	switch {
	case !h.DNSSEC:
	case resp.AuthenticatedData:
		out.dnssec = querylog.DNSSECSecure
	case h.NTA.Match(r.Question[0].Name):
		out.dnssec = querylog.DNSSECSkipped
	default:
		out.dnssec = querylog.DNSSECInsecure
	}
	return resp, out
}

func reply(r *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	m.RecursionAvailable = true
	return m
}

// lookup returns the cached or freshly resolved answer for r. The returned
// message is private to the caller.
func (h *Handler) lookup(r *dns.Msg) (*dns.Msg, int, error) {
	if hit, refresh := h.Cache.GetEx(r); hit != nil {
		if refresh {
			h.prefetch(r)
		}
		return hit, fromCache, nil
	}
	resp, err := h.resolve(r)
	if err != nil {
		// Serve an expired answer (RFC 8767) unless validation said it is bogus.
		if !errors.Is(err, resolver.ErrBogus) {
			if s := h.Cache.GetStale(r); s != nil {
				return s, stale, nil
			}
		}
		return nil, fresh, err
	}
	return resp.Copy(), fresh, nil
}

// prefetch refreshes a popular, nearly expired entry in the background,
// with at most 8 refreshes in flight.
func (h *Handler) prefetch(r *dns.Msg) {
	h.semOnce.Do(func() { h.sem = make(chan struct{}, 8) })
	select {
	case h.sem <- struct{}{}:
	default:
		return
	}
	q := r.Copy()
	go func() {
		defer func() { <-h.sem }()
		_, _ = h.resolve(q)
	}()
}

// resolve resolves r and caches the answer; identical concurrent calls share
// one resolution. The returned message is shared: copy before modifying.
func (h *Handler) resolve(r *dns.Msg) (*dns.Msg, error) {
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second // cold recursive+DNSSEC walks can take several seconds
	}
	// Identical concurrent misses share one resolution.
	key := strings.ToLower(r.Question[0].Name) + "|" + strconv.Itoa(int(r.Question[0].Qtype))
	if o := r.IsEdns0(); o != nil && o.Do() {
		key += "|do"
	}
	if r.CheckingDisabled {
		key += "|cd"
	}
	v, err, _ := h.flight.Do(key, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		resp, err := h.Resolver.Resolve(ctx, r)
		if err != nil {
			return nil, err
		}
		if resp == nil {
			return nil, errors.New("empty response")
		}
		h.Cache.Put(r, resp) // stores a copy; the real answer is cached unfiltered
		return resp, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*dns.Msg), nil
}

// localReply builds the authoritative reply for a local answer, resolving
// the target of a local CNAME that points outside the local zone.
func (h *Handler) localReply(client netip.Addr, r *dns.Msg, ans localdns.Answer) (*dns.Msg, outcome) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.RecursionAvailable = true
	m.Answer = ans.RRs
	if ans.Chase == "" {
		return m, outcome{status: querylog.Local}
	}
	if d := h.Filter.Decide(client, ans.Chase); d.Blocked {
		return h.Block.Reply(r), outcome{status: querylog.Blocked, reason: d.Reason, listID: d.ID}
	}
	q2 := new(dns.Msg)
	q2.SetQuestion(dns.Fqdn(ans.Chase), r.Question[0].Qtype)
	q2.RecursionDesired = true
	resp, _, err := h.lookup(q2)
	if err != nil {
		return reply(r, dns.RcodeServerFailure), outcome{status: querylog.Failed}
	}
	for _, rr := range resp.Answer {
		if cn, ok := rr.(*dns.CNAME); ok && h.Filter.Decide(client, cn.Target).Blocked {
			return h.Block.Reply(r), outcome{status: querylog.Blocked, reason: filter.ReasonCNAME}
		}
	}
	m.Authoritative = false
	m.Answer = append(m.Answer, resp.Answer...)
	m.Rcode = resp.Rcode
	return m, outcome{status: querylog.Local}
}
