// Package server wires the DNS listeners to the query pipeline.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/filter"
	"github.com/btafoya/holed/internal/localdns"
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
	Timeout  time.Duration // overall per-query deadline; default 5s
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	resp := h.handle(clientAddr(w.RemoteAddr()), r)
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

func (h *Handler) handle(client netip.Addr, r *dns.Msg) *dns.Msg {
	if r.Opcode != dns.OpcodeQuery {
		return reply(r, dns.RcodeNotImplemented)
	}
	if len(r.Question) != 1 {
		return reply(r, dns.RcodeFormatError)
	}

	if ans, ok := h.Local.Lookup(r.Question[0]); ok {
		return h.localReply(client, r, ans)
	}

	dec := h.Filter.Decide(client, r.Question[0].Name)
	if dec.Blocked {
		return h.Block.Reply(r)
	}

	resp, err := h.lookup(r)
	if err != nil {
		if h.Log != nil {
			h.Log.Warn("resolve failed", "name", r.Question[0].Name, "err", err)
		}
		return reply(r, dns.RcodeServerFailure)
	}

	// Deep inspection: block if any CNAME target is itself blocked, unless
	// the queried name was explicitly allowed.
	if h.Filter != nil && !dec.Allowed() {
		for _, rr := range resp.Answer {
			if cn, ok := rr.(*dns.CNAME); ok && h.Filter.Decide(client, cn.Target).Blocked {
				return h.Block.Reply(r)
			}
		}
	}

	resp.Id = r.Id
	resp.Question = r.Question
	resp.RecursionAvailable = true
	return resp
}

func reply(r *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	m.RecursionAvailable = true
	return m
}

// lookup returns the cached or freshly resolved answer for r. The returned
// message is private to the caller.
func (h *Handler) lookup(r *dns.Msg) (*dns.Msg, error) {
	if hit := h.Cache.Get(r); hit != nil {
		return hit, nil
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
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
}

// localReply builds the authoritative reply for a local answer, resolving
// the target of a local CNAME that points outside the local zone.
func (h *Handler) localReply(client netip.Addr, r *dns.Msg, ans localdns.Answer) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.RecursionAvailable = true
	m.Answer = ans.RRs
	if ans.Chase == "" {
		return m
	}
	if h.Filter.Decide(client, ans.Chase).Blocked {
		return h.Block.Reply(r)
	}
	q2 := new(dns.Msg)
	q2.SetQuestion(dns.Fqdn(ans.Chase), r.Question[0].Qtype)
	q2.RecursionDesired = true
	resp, err := h.lookup(q2)
	if err != nil {
		return reply(r, dns.RcodeServerFailure)
	}
	for _, rr := range resp.Answer {
		if cn, ok := rr.(*dns.CNAME); ok && h.Filter.Decide(client, cn.Target).Blocked {
			return h.Block.Reply(r)
		}
	}
	m.Authoritative = false
	m.Answer = append(m.Answer, resp.Answer...)
	m.Rcode = resp.Rcode
	return m
}
