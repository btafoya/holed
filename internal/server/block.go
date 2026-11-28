package server

import (
	"net"
	"net/netip"

	"github.com/miekg/dns"
)

const blockTTL = 2

// Blocker builds replies for blocked queries.
type Blocker struct {
	Mode       string // null (default), nxdomain, nodata, ip, refused
	IPv4, IPv6 netip.Addr
}

// Reply returns the blocked response for r.
func (b Blocker) Reply(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	switch b.Mode {
	case "nxdomain":
		m.Rcode = dns.RcodeNameError
	case "refused":
		m.Rcode = dns.RcodeRefused
	case "nodata":
		// empty NOERROR
	default: // "null" and "ip"
		v4, v6 := b.IPv4, b.IPv6
		if b.Mode != "ip" {
			v4, v6 = netip.IPv4Unspecified(), netip.IPv6Unspecified()
		}
		q := r.Question[0]
		hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: blockTTL}
		switch {
		case q.Qtype == dns.TypeA && v4.IsValid():
			hdr.Rrtype = dns.TypeA
			m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IP(v4.AsSlice())}}
		case q.Qtype == dns.TypeAAAA && v6.IsValid():
			hdr.Rrtype = dns.TypeAAAA
			m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IP(v6.AsSlice())}}
		}
	}
	return m
}
