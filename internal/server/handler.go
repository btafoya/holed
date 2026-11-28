// Package server wires the DNS listeners to the query pipeline.
package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/resolver"
)

// Handler is the query pipeline: validate, cache, resolve, cache store.
// Later phases insert local DNS and the filter engine before the cache.
type Handler struct {
	Resolver resolver.Resolver
	Cache    *cache.Cache
	Log      *slog.Logger
	Timeout  time.Duration // overall per-query deadline; default 5s
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	resp := h.handle(r)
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

func (h *Handler) handle(r *dns.Msg) *dns.Msg {
	if r.Opcode != dns.OpcodeQuery {
		return reply(r, dns.RcodeNotImplemented)
	}
	if len(r.Question) != 1 {
		return reply(r, dns.RcodeFormatError)
	}

	if hit := h.Cache.Get(r); hit != nil {
		hit.Id = r.Id
		hit.Question = r.Question
		hit.RecursionAvailable = true
		return hit
	}

	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	resp, err := h.Resolver.Resolve(ctx, r)
	if err != nil || resp == nil {
		if h.Log != nil {
			h.Log.Warn("resolve failed", "name", r.Question[0].Name, "err", err)
		}
		return reply(r, dns.RcodeServerFailure)
	}
	h.Cache.Put(r, resp)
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
