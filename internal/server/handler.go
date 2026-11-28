// Package server wires the DNS listeners to the query pipeline.
package server

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/filter"
	"github.com/btafoya/holed/internal/resolver"
)

// Handler is the query pipeline: validate, filter, cache, resolve, cache
// store, then CNAME-target inspection. Later phases add local DNS before
// the filter.
type Handler struct {
	Resolver resolver.Resolver
	Cache    *cache.Cache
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

	dec := h.Filter.Decide(client, r.Question[0].Name)
	if dec.Blocked {
		return h.Block.Reply(r)
	}

	resp := h.Cache.Get(r)
	if resp == nil {
		timeout := h.Timeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		var err error
		resp, err = h.Resolver.Resolve(ctx, r)
		if err != nil || resp == nil {
			if h.Log != nil {
				h.Log.Warn("resolve failed", "name", r.Question[0].Name, "err", err)
			}
			return reply(r, dns.RcodeServerFailure)
		}
		h.Cache.Put(r, resp) // stores a copy; the real answer is cached unfiltered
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
