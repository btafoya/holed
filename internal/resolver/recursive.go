package resolver

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// RootHints are the IPv4 addresses of the root servers (a-m).
var RootHints = []string{
	"198.41.0.4:53", "170.247.170.2:53", "192.33.4.12:53", "199.7.91.13:53",
	"192.203.230.10:53", "192.5.5.241:53", "192.112.36.4:53", "198.97.190.53:53",
	"192.36.148.17:53", "192.58.128.30:53", "193.0.14.129:53", "199.7.83.42:53",
	"202.12.27.33:53",
}

const (
	maxSteps  = 24 // referrals per lookup
	maxCNAMEs = 8
	maxNSDeep = 4 // nested lookups for glueless name servers
)

// Recursive resolves names iteratively from the root servers. It always asks
// for DNSSEC records (DO=1) and strips them from replies unless the client
// asked for them; wrap it in a Validator to verify signatures.
type Recursive struct {
	Roots   []string      // host:port; default RootHints
	Port    string        // port for name servers found via glue; default "53"
	Timeout time.Duration // per-server; default 2s
	IPv6    bool          // also use AAAA glue for name servers (host needs working IPv6)

	mu    sync.Mutex
	cuts  map[string]cut // zone -> servers, learned from referrals
	nowFn func() time.Time
}

type cut struct {
	servers []string
	exp     time.Time
}

func (r *Recursive) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

func (r *Recursive) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if len(q.Question) != 1 {
		return nil, errors.New("recursive: need exactly one question")
	}
	qq := q.Question[0]
	resp, err := r.resolve(ctx, qq.Name, qq.Qtype, 0)
	if err != nil {
		return nil, err
	}
	out := new(dns.Msg)
	out.SetReply(q)
	out.RecursionAvailable = true
	out.Rcode = resp.Rcode
	out.Answer, out.Ns, out.Extra = resp.Answer, resp.Ns, nil
	if o := q.IsEdns0(); o != nil {
		out.SetEdns0(1232, o.Do())
		if !o.Do() {
			StripDNSSEC(out)
		}
	} else {
		StripDNSSEC(out)
	}
	return out, nil
}

// resolve follows CNAME chains that cross zones.
func (r *Recursive) resolve(ctx context.Context, name string, qtype uint16, depth int) (*dns.Msg, error) {
	var acc []dns.RR
	cur := dns.Fqdn(name)
	for range maxCNAMEs {
		resp, err := r.iterate(ctx, cur, qtype, depth)
		if err != nil {
			return nil, err
		}
		acc = append(acc, resp.Answer...)
		next, done := chase(acc, name, qtype)
		if done || resp.Rcode != dns.RcodeSuccess || next == "" || len(resp.Answer) == 0 {
			resp.Answer = acc
			return resp, nil
		}
		cur = next
	}
	return nil, errors.New("recursive: CNAME chain too long")
}

// chase walks CNAMEs in rrs from name. done is true if the chain ends in a
// record of qtype (or qtype is CNAME); otherwise next is the unresolved target.
func chase(rrs []dns.RR, name string, qtype uint16) (next string, done bool) {
	cur := strings.ToLower(dns.Fqdn(name))
	for range maxCNAMEs + 1 {
		var cn *dns.CNAME
		for _, rr := range rrs {
			if !strings.EqualFold(rr.Header().Name, cur) {
				continue
			}
			if rr.Header().Rrtype == qtype || qtype == dns.TypeANY {
				return "", true
			}
			if c, ok := rr.(*dns.CNAME); ok {
				cn = c
			}
		}
		if qtype == dns.TypeCNAME {
			return "", true
		}
		if cn == nil {
			return cur, false
		}
		cur = strings.ToLower(cn.Target)
	}
	return cur, false
}

// iterate performs one zone-walking lookup and returns the first
// authoritative response (answer, NODATA or NXDOMAIN).
func (r *Recursive) iterate(ctx context.Context, name string, qtype uint16, depth int) (*dns.Msg, error) {
	zone, servers := r.closest(name, qtype)
	for range maxSteps {
		resp, err := r.askAny(ctx, servers, name, qtype)
		if err != nil {
			return nil, err
		}
		if resp.Rcode == dns.RcodeNameError || len(resp.Answer) > 0 || resp.Authoritative {
			return resp, nil
		}
		// Referral: NS records in the authority section for a deeper zone.
		var nsZone string
		var targets []string
		var ttl uint32 = 3600
		for _, rr := range resp.Ns {
			if ns, ok := rr.(*dns.NS); ok {
				nsZone = strings.ToLower(ns.Hdr.Name)
				targets = append(targets, strings.ToLower(ns.Ns))
				ttl = min(ttl, ns.Hdr.Ttl)
			}
		}
		if len(targets) == 0 || !dns.IsSubDomain(zone, nsZone) || nsZone == zone || !dns.IsSubDomain(nsZone, strings.ToLower(name)) {
			return nil, fmt.Errorf("recursive: bad referral for %s from zone %s", name, zone)
		}
		servers = r.addrs(ctx, resp, targets, depth)
		if len(servers) == 0 {
			return nil, fmt.Errorf("recursive: no addresses for %s name servers", nsZone)
		}
		zone = nsZone
		r.store(zone, servers, time.Duration(max(ttl, 60))*time.Second)
	}
	return nil, errors.New("recursive: too many referrals")
}

// addrs returns host:port for each target using glue, resolving the rest.
func (r *Recursive) addrs(ctx context.Context, resp *dns.Msg, targets []string, depth int) []string {
	port := r.Port
	if port == "" {
		port = "53"
	}
	want := map[string]bool{}
	for _, t := range targets {
		want[t] = true
	}
	var out []string
	have := map[string]bool{}
	for _, rr := range resp.Extra {
		n := strings.ToLower(rr.Header().Name)
		if !want[n] {
			continue
		}
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			if !r.IPv6 {
				continue
			}
			ip = v.AAAA
		}
		if ip != nil {
			out = append(out, net.JoinHostPort(ip.String(), port))
			have[n] = true
		}
	}
	if len(out) > 0 || depth >= maxNSDeep {
		return out
	}
	for _, t := range targets { // glueless: resolve a few NS names
		if len(out) >= 3 {
			break
		}
		m, err := r.resolve(ctx, t, dns.TypeA, depth+1)
		if err != nil {
			continue
		}
		for _, rr := range m.Answer {
			if a, ok := rr.(*dns.A); ok {
				out = append(out, net.JoinHostPort(a.A.String(), port))
			}
		}
	}
	return out
}

func (r *Recursive) closest(name string, qtype uint16) (string, []string) {
	name = strings.ToLower(dns.Fqdn(name))
	if qtype == dns.TypeDS && name != "." { // DS lives in the parent zone
		name = name[strings.IndexByte(name, '.')+1:]
		if name == "" {
			name = "."
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for n := name; ; {
		if c, ok := r.cuts[n]; ok && r.now().Before(c.exp) {
			return n, c.servers
		}
		if n == "." {
			break
		}
		n = n[strings.IndexByte(n, '.')+1:]
		if n == "" {
			n = "."
		}
	}
	roots := r.Roots
	if len(roots) == 0 {
		roots = RootHints
	}
	return ".", roots
}

func (r *Recursive) store(zone string, servers []string, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cuts == nil {
		r.cuts = map[string]cut{}
	}
	if len(r.cuts) > 5000 { // ponytail: crude bound; drop everything and relearn
		clear(r.cuts)
	}
	r.cuts[zone] = cut{servers: servers, exp: r.now().Add(min(ttl, 6*time.Hour))}
}

// askAny tries servers (random order, up to 4) until one gives a usable reply.
func (r *Recursive) askAny(ctx context.Context, servers []string, name string, qtype uint16) (*dns.Msg, error) {
	order := rand.Perm(len(servers))
	var lastErr error = errors.New("no servers")
	for i, idx := range order {
		if i == 4 {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := r.exchange(ctx, servers[idx], name, qtype)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
			lastErr = fmt.Errorf("%s: rcode %s", servers[idx], dns.RcodeToString[resp.Rcode])
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

func (r *Recursive) exchange(ctx context.Context, addr, name string, qtype uint16) (*dns.Msg, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.RecursionDesired = false
	q.SetEdns0(1232, true)
	c := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := c.ExchangeContext(ctx, q, addr)
	if err == nil && resp.Truncated {
		c = &dns.Client{Net: "tcp", Timeout: timeout}
		resp, _, err = c.ExchangeContext(ctx, q, addr)
	}
	return resp, err
}

// StripDNSSEC removes RRSIG, NSEC and NSEC3 records (and the OPT record) from
// m, for clients that did not set the DO bit.
func StripDNSSEC(m *dns.Msg) {
	keep := func(rrs []dns.RR) []dns.RR {
		out := rrs[:0]
		for _, rr := range rrs {
			switch rr.Header().Rrtype {
			case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
				if len(m.Question) == 1 && m.Question[0].Qtype == rr.Header().Rrtype {
					out = append(out, rr)
				}
			case dns.TypeOPT:
			default:
				out = append(out, rr)
			}
		}
		return out
	}
	m.Answer, m.Ns, m.Extra = keep(m.Answer), keep(m.Ns), keep(m.Extra)
}

// Hybrid tries Primary and, on error, Fallback.
type Hybrid struct{ Primary, Fallback Resolver }

func (h Hybrid) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	resp, err := h.Primary.Resolve(ctx, q)
	if err != nil {
		return h.Fallback.Resolve(ctx, q)
	}
	return resp, nil
}
