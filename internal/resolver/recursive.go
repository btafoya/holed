package resolver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/persist"
)

// RootHints are the IPv4 addresses of the root servers (a-m).
var RootHints = []string{
	"198.41.0.4:53", "170.247.170.2:53", "192.33.4.12:53", "199.7.91.13:53",
	"192.203.230.10:53", "192.5.5.241:53", "192.112.36.4:53", "198.97.190.53:53",
	"192.36.148.17:53", "192.58.128.30:53", "193.0.14.129:53", "199.7.83.42:53",
	"202.12.27.33:53",
}

const (
	maxSteps   = 24 // referrals per lookup
	maxCNAMEs  = 8
	maxNSDeep  = 4   // nested lookups for glueless name servers
	maxQueries = 200 // upstream queries per client query (amplification bound)
	maxCuts    = 5000
	maxServers = 10000
)

var (
	errBudget    = errors.New("recursive: upstream query budget exhausted")
	errRootsDown = errors.New("recursive: root servers unreachable")
)

type budgetKey struct{}

// withBudget attaches a shared upstream-query budget to ctx unless it has one.
func withBudget(ctx context.Context) context.Context {
	if ctx.Value(budgetKey{}) != nil {
		return ctx
	}
	b := new(atomic.Int32)
	b.Store(maxQueries)
	return context.WithValue(ctx, budgetKey{}, b)
}

func spend(ctx context.Context) error {
	if b, ok := ctx.Value(budgetKey{}).(*atomic.Int32); ok && b.Add(-1) < 0 {
		return errBudget
	}
	return nil
}

// Recursive resolves names iteratively from the root servers. It always asks
// for DNSSEC records (DO=1) and strips them from replies unless the client
// asked for them; wrap it in a Validator to verify signatures.
//
// Queries use QNAME minimisation (RFC 9156, relaxed), 0x20 case randomisation,
// strict bailiwick checks, per-server RTT ordering with back-off, and a cap on
// upstream queries per client query.
type Recursive struct {
	Roots   []string      // bootstrap host:port; default RootHints
	Port    string        // port for name servers found via glue; default "53"
	Timeout time.Duration // per-server; default 2s
	IPv6    bool          // also use AAAA glue for name servers (host needs working IPv6)

	mu        sync.Mutex
	cuts      map[string]cut // zone -> servers, learned from referrals
	primed    []string       // root servers from the last priming query
	primedExp time.Time
	lastPrime time.Time
	srv       map[string]*srvStat
	down      atomic.Bool // priming failed: roots unreachable
	nowFn     func() time.Time
}

type cut struct {
	servers []string
	exp     time.Time
}

type srvStat struct {
	srtt  time.Duration
	fails int
	until time.Time // back-off end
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
	ctx = withBudget(ctx)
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
// authoritative response (answer, NODATA or NXDOMAIN). Each step asks only for
// the next label (QNAME minimisation); when a server cannot handle that, the
// step is repeated with the full name (relaxed mode).
func (r *Recursive) iterate(ctx context.Context, name string, qtype uint16, depth int) (*dns.Msg, error) {
	full := dns.Fqdn(name)
	total := dns.CountLabel(full)
	zone, servers := r.closest(full, qtype)
	if zone == "." && r.down.Load() {
		return nil, errRootsDown
	}
	n := dns.CountLabel(zone) // labels already resolved
	for range maxSteps {
		qn, qt, minimised := full, qtype, false
		if n+1 < total {
			labels := dns.SplitDomainName(full)
			qn, qt, minimised = dns.Fqdn(strings.Join(labels[len(labels)-n-1:], ".")), dns.TypeNS, true
		}
		resp, err := r.askAny(ctx, servers, qn, qt)
		if minimised && (err != nil || resp.Rcode == dns.RcodeNameError || !usable(resp)) {
			// relaxed fallback: server mishandles minimised names
			minimised = false
			resp, err = r.askAny(ctx, servers, full, qtype)
		}
		if err != nil {
			return nil, err
		}
		if minimised && resp.Rcode == dns.RcodeSuccess && !isReferral(resp, zone, full) {
			n++ // still inside this zone: ask for one more label
			continue
		}
		if resp.Rcode == dns.RcodeNameError || len(resp.Answer) > 0 || resp.Authoritative {
			sanitize(resp, full, zone)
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
		if len(targets) == 0 || !dns.IsSubDomain(zone, nsZone) || nsZone == zone || !dns.IsSubDomain(nsZone, strings.ToLower(full)) {
			return nil, fmt.Errorf("recursive: bad referral for %s from zone %s", name, zone)
		}
		servers = r.addrs(ctx, resp, zone, targets, depth) // glue must be in-bailiwick of the answering (parent) zone
		if len(servers) == 0 {
			return nil, fmt.Errorf("recursive: no addresses for %s name servers", nsZone)
		}
		zone = nsZone
		n = dns.CountLabel(zone)
		r.store(zone, servers, time.Duration(max(ttl, 60))*time.Second)
	}
	return nil, errors.New("recursive: too many referrals")
}

// usable reports whether a response to a minimised query is something we can
// act on: a referral, an answer or an authoritative reply.
func usable(resp *dns.Msg) bool {
	if resp.Authoritative || len(resp.Answer) > 0 {
		return true
	}
	for _, rr := range resp.Ns {
		if _, ok := rr.(*dns.NS); ok {
			return true
		}
	}
	return false
}

// isReferral reports whether resp delegates to a zone below zone that covers name.
func isReferral(resp *dns.Msg, zone, name string) bool {
	if resp.Authoritative || len(resp.Answer) > 0 {
		return false
	}
	for _, rr := range resp.Ns {
		if ns, ok := rr.(*dns.NS); ok {
			z := strings.ToLower(ns.Hdr.Name)
			if z != zone && dns.IsSubDomain(zone, z) && dns.IsSubDomain(z, strings.ToLower(name)) {
				return true
			}
		}
	}
	return false
}

// sanitize drops records an authoritative server had no business sending:
// answers outside zone or outside the in-zone CNAME chain of qname (resolve
// chases the rest at the right servers), and authority data outside zone.
func sanitize(m *dns.Msg, qname, zone string) {
	inZone := func(rr dns.RR) bool { return dns.IsSubDomain(zone, dns.CanonicalName(rr.Header().Name)) }
	names := map[string]bool{dns.CanonicalName(qname): true}
	for grew := true; grew; {
		grew = false
		for _, rr := range m.Answer {
			if c, ok := rr.(*dns.CNAME); ok && inZone(c) && names[dns.CanonicalName(c.Hdr.Name)] && !names[dns.CanonicalName(c.Target)] {
				names[dns.CanonicalName(c.Target)] = true
				grew = true
			}
		}
	}
	// NXDOMAIN describes the end of the CNAME chain (RFC 6604); a server has no
	// say about a target outside its zone, so let resolve ask who does.
	if m.Rcode == dns.RcodeNameError {
		for n := range names {
			if !dns.IsSubDomain(zone, n) {
				m.Rcode = dns.RcodeSuccess
			}
		}
	}
	m.Answer = slices.DeleteFunc(m.Answer, func(rr dns.RR) bool {
		owner := dns.CanonicalName(rr.Header().Name)
		if !inZone(rr) {
			return true
		}
		if names[owner] {
			return false
		}
		if rr.Header().Rrtype == dns.TypeDNAME {
			for n := range names {
				if dns.IsSubDomain(owner, n) {
					return false
				}
			}
		}
		return true
	})
	m.Ns = slices.DeleteFunc(m.Ns, func(rr dns.RR) bool {
		return !dns.IsSubDomain(zone, dns.CanonicalName(rr.Header().Name))
	})
}

// addrs returns host:port for each target using glue that is in-bailiwick of
// zone (the zone that sent the referral), resolving the rest.
func (r *Recursive) addrs(ctx context.Context, resp *dns.Msg, zone string, targets []string, depth int) []string {
	port := r.Port
	if port == "" {
		port = "53"
	}
	want := map[string]bool{}
	for _, t := range targets {
		want[t] = true
	}
	var out []string
	for _, rr := range resp.Extra {
		n := strings.ToLower(rr.Header().Name)
		if !want[n] || !dns.IsSubDomain(zone, n) {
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

func (r *Recursive) bootstrap() []string {
	if len(r.Roots) > 0 {
		return r.Roots
	}
	return RootHints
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
	if len(r.primed) > 0 && r.now().Before(r.primedExp) {
		return ".", r.primed
	}
	return ".", r.bootstrap()
}

func (r *Recursive) store(zone string, servers []string, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cuts == nil {
		r.cuts = map[string]cut{}
	}
	if len(r.cuts) >= maxCuts { // evict the entries closest to expiry
		r.evictCuts()
	}
	r.cuts[zone] = cut{servers: servers, exp: r.now().Add(min(ttl, 6*time.Hour))}
}

// evictCuts drops the soonest-expiring tenth. Caller holds r.mu.
func (r *Recursive) evictCuts() {
	type kv struct {
		k string
		e time.Time
	}
	all := make([]kv, 0, len(r.cuts))
	for k, c := range r.cuts {
		all = append(all, kv{k, c.exp})
	}
	slices.SortFunc(all, func(a, b kv) int { return a.e.Compare(b.e) })
	for _, x := range all[:len(all)/10+1] {
		delete(r.cuts, x.k)
	}
}

// order sorts servers by smoothed RTT, unknown servers randomly (so they get
// tried), and servers in back-off last.
func (r *Recursive) order(servers []string) []string {
	now := r.now()
	type sc struct {
		s     string
		score time.Duration
	}
	scs := make([]sc, len(servers))
	r.mu.Lock()
	for i, s := range servers {
		st := r.srv[s]
		switch {
		case st == nil:
			scs[i] = sc{s, time.Duration(rand.IntN(200)) * time.Millisecond}
		case now.Before(st.until):
			scs[i] = sc{s, time.Hour + st.srtt}
		default:
			scs[i] = sc{s, st.srtt}
		}
	}
	r.mu.Unlock()
	slices.SortStableFunc(scs, func(a, b sc) int { return int(a.score - b.score) })
	out := make([]string, len(scs))
	for i, x := range scs {
		out[i] = x.s
	}
	return out
}

// note records the outcome of one exchange with server s.
func (r *Recursive) note(s string, rtt time.Duration, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.srv == nil {
		r.srv = map[string]*srvStat{}
	}
	if len(r.srv) >= maxServers { // ponytail: crude bound; relearn RTTs
		clear(r.srv)
	}
	st := r.srv[s]
	if st == nil {
		st = &srvStat{}
		r.srv[s] = st
	}
	if ok {
		if st.srtt == 0 {
			st.srtt = rtt
		} else {
			st.srtt = (7*st.srtt + rtt) / 8
		}
		st.fails, st.until = 0, time.Time{}
		return
	}
	st.fails++
	st.until = r.now().Add(min(time.Duration(1<<min(st.fails, 9))*time.Second, 5*time.Minute))
}

// askAny tries servers (best first, up to 4) until one gives a usable reply.
func (r *Recursive) askAny(ctx context.Context, servers []string, name string, qtype uint16) (*dns.Msg, error) {
	var lastErr error = errors.New("no servers")
	for i, s := range r.order(servers) {
		if i == 4 {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := spend(ctx); err != nil {
			return nil, err
		}
		start := time.Now()
		resp, err := r.exchange(ctx, s, name, qtype)
		if err == nil && resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
			err = fmt.Errorf("%s: rcode %s", s, dns.RcodeToString[resp.Rcode])
		}
		if err != nil {
			if ctx.Err() == nil {
				r.note(s, 0, false)
			}
			lastErr = err
			continue
		}
		r.note(s, time.Since(start), true)
		return resp, nil
	}
	return nil, lastErr
}

// randomCase flips the case of each ASCII letter at random (0x20 encoding).
func randomCase(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' && rand.IntN(2) == 0 {
			b[i] = c - 32
		} else if c >= 'A' && c <= 'Z' && rand.IntN(2) == 0 {
			b[i] = c + 32
		}
	}
	return string(b)
}

func (r *Recursive) exchange(ctx context.Context, addr, name string, qtype uint16) (*dns.Msg, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	name = dns.Fqdn(name)
	qn := randomCase(name)
	q := new(dns.Msg)
	q.SetQuestion(qn, qtype)
	q.RecursionDesired = false
	q.SetEdns0(1232, true)
	c := &dns.Client{Net: "udp", Timeout: timeout}
	resp, _, err := c.ExchangeContext(ctx, q, addr)
	if err == nil && resp.Truncated {
		c = &dns.Client{Net: "tcp", Timeout: timeout}
		resp, _, err = c.ExchangeContext(ctx, q, addr)
	}
	if err != nil {
		return nil, err
	}
	// The reply must echo our question exactly, case included (0x20).
	if len(resp.Question) != 1 || resp.Question[0].Name != qn || resp.Question[0].Qtype != qtype || resp.Question[0].Qclass != dns.ClassINET {
		return nil, fmt.Errorf("%s: reply does not match question", addr)
	}
	for _, sec := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} { // undo the case scrambling
		for _, rr := range sec {
			if h := rr.Header(); strings.EqualFold(h.Name, name) {
				h.Name = name
			}
		}
	}
	return resp, nil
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

// Prime asks the bootstrap roots for the root NS set and uses the answer in
// place of the built-in hints. It returns how long the answer stays valid.
func (r *Recursive) Prime(ctx context.Context) (time.Duration, error) {
	ctx = withBudget(ctx)
	resp, err := r.askAny(ctx, r.bootstrap(), ".", dns.TypeNS)
	if err == nil {
		var addrs []string
		ttl := uint32(0)
		names := map[string]bool{}
		for _, rr := range resp.Answer {
			if ns, ok := rr.(*dns.NS); ok && dns.CanonicalName(ns.Hdr.Name) == "." {
				names[strings.ToLower(ns.Ns)] = true
				if ttl == 0 || ns.Hdr.Ttl < ttl {
					ttl = ns.Hdr.Ttl
				}
			}
		}
		port := r.Port
		if port == "" {
			port = "53"
		}
		for _, rr := range resp.Extra {
			if !names[strings.ToLower(rr.Header().Name)] {
				continue
			}
			switch v := rr.(type) {
			case *dns.A:
				addrs = append(addrs, net.JoinHostPort(v.A.String(), port))
			case *dns.AAAA:
				if r.IPv6 {
					addrs = append(addrs, net.JoinHostPort(v.AAAA.String(), port))
				}
			}
		}
		if len(addrs) == 0 {
			err = errors.New("root NS answer carried no addresses")
		} else {
			d := time.Duration(max(ttl, 60)) * time.Second
			r.mu.Lock()
			r.primed, r.primedExp, r.lastPrime = addrs, r.now().Add(d), r.now()
			r.mu.Unlock()
			r.down.Store(false)
			return d, nil
		}
	}
	r.down.Store(true)
	return 0, err
}

// RunPriming primes at start and again when the root NS set expires. While the
// roots are unreachable it retries with back-off and queries fail fast.
func (r *Recursive) RunPriming(ctx context.Context, log *slog.Logger) {
	backoff := time.Second
	failing := false
	for {
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		ttl, err := r.Prime(c)
		cancel()
		wait := ttl
		if err != nil {
			if !failing && log != nil {
				log.Error("cannot reach root servers; recursive queries will fail until they are reachable (retrying)", "err", err)
			}
			failing = true
			wait = backoff
			backoff = min(backoff*2, 30*time.Second)
		} else {
			if failing && log != nil {
				log.Info("root servers reachable again")
			}
			failing, backoff = false, time.Second
			if log != nil {
				log.Debug("root priming ok", "next", ttl)
			}
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
	}
}

// Status is the resolver's health, for the API.
type Status struct {
	RootsOK     bool      `json:"roots_ok"`
	LastPrime   time.Time `json:"last_prime"`
	Delegations int       `json:"delegations"`
	Servers     int       `json:"servers"`
}

func (r *Recursive) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Status{RootsOK: !r.down.Load(), LastPrime: r.lastPrime, Delegations: len(r.cuts), Servers: len(r.srv)}
}

// Dump implements persist.Source for the delegation cache.
func (r *Recursive) Dump() []persist.Item {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []persist.Item
	for z, c := range r.cuts {
		if b, err := json.Marshal(c.servers); err == nil && r.now().Before(c.exp) {
			out = append(out, persist.Item{Key: z, Val: b, Exp: c.exp})
		}
	}
	return out
}

// Load implements persist.Source.
func (r *Recursive) Load(items []persist.Item) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cuts == nil {
		r.cuts = map[string]cut{}
	}
	for _, it := range items {
		var s []string
		if json.Unmarshal(it.Val, &s) == nil && len(s) > 0 && len(r.cuts) < maxCuts {
			r.cuts[it.Key] = cut{servers: s, exp: it.Exp}
		}
	}
}
