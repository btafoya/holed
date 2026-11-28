package localdns

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"

	"github.com/miekg/dns"
)

type addrRec struct {
	ip  netip.Addr
	ttl uint32
}

type ptrRec struct {
	target string // lowercase, no trailing dot
	ttl    uint32
}

type nameRecs struct {
	a, aaaa  []addrRec
	cname    string
	cnameTTL uint32
	ptr      []ptrRec
}

type snap struct {
	names   map[string]*nameRecs
	autoPTR map[netip.Addr][]ptrRec
}

// Stats describes a loaded zone.
type Stats struct {
	Names, Records, Invalid, HostsEntries int
}

// Zone is the set of local records. A nil *Zone has no records. It is safe
// for concurrent use; Reload swaps in a new snapshot atomically.
type Zone struct{ s atomic.Pointer[snap] }

// Answer is a local response. Chase, if set, is a CNAME target outside the
// local zone that the pipeline must resolve and append.
type Answer struct {
	RRs   []dns.RR
	Chase string
}

type builder struct {
	s  *snap
	st Stats
}

func newBuilder() *builder {
	return &builder{s: &snap{names: map[string]*nameRecs{}, autoPTR: map[netip.Addr][]ptrRec{}}}
}

func (b *builder) get(name string) *nameRecs {
	n := b.s.names[name]
	if n == nil {
		n = &nameRecs{}
		b.s.names[name] = n
		b.st.Names++
	}
	return n
}

func addPTR(l []ptrRec, p ptrRec) []ptrRec {
	for _, e := range l {
		if e.target == p.target {
			return l
		}
	}
	return append(l, p)
}

// add records one record; it returns false if the record is invalid.
func (b *builder) add(name, typ, value string, ttl uint32) bool {
	name = Normalize(name)
	if !validName(name) {
		return false
	}
	switch strings.ToUpper(typ) {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil {
			return false
		}
		ip = ip.Unmap()
		isA := strings.EqualFold(typ, "A")
		if isA != ip.Is4() {
			return false
		}
		n := b.get(name)
		list := &n.a
		if !isA {
			list = &n.aaaa
		}
		for _, e := range *list {
			if e.ip == ip {
				return true
			}
		}
		*list = append(*list, addrRec{ip, ttl})
		if !ip.IsUnspecified() {
			b.s.autoPTR[ip] = addPTR(b.s.autoPTR[ip], ptrRec{name, ttl})
		}
	case "CNAME":
		t := Normalize(value)
		if !validName(t) || t == name {
			return false
		}
		n := b.get(name)
		n.cname, n.cnameTTL = t, ttl
	case "PTR":
		t := Normalize(value)
		if !validName(t) {
			return false
		}
		n := b.get(name)
		n.ptr = addPTR(n.ptr, ptrRec{t, ttl})
	default:
		return false
	}
	b.st.Records++
	return true
}

func (b *builder) hosts(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fs := strings.Fields(line)
		if len(fs) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fs[0])
		if err != nil {
			b.st.Invalid++
			continue
		}
		typ := "AAAA"
		if ip.Unmap().Is4() {
			typ = "A"
		}
		for _, name := range fs[1:] {
			if b.add(name, typ, ip.String(), 0) {
				b.st.HostsEntries++
			} else {
				b.st.Invalid++
			}
		}
	}
	return sc.Err()
}

// Reload rebuilds the zone from the local_record table and the given hosts
// files, and swaps it in. If a hosts file cannot be read, the previous
// zone is kept and an error is returned.
func (z *Zone) Reload(ctx context.Context, db *sql.DB, hostsFiles []string) (Stats, error) {
	b := newBuilder()
	if db != nil {
		rows, err := db.QueryContext(ctx, `SELECT name, type, value, ttl FROM local_record WHERE enabled = 1 ORDER BY id`)
		if err != nil {
			return b.st, err
		}
		for rows.Next() {
			var name, typ, value string
			var ttl int64
			if err := rows.Scan(&name, &typ, &value, &ttl); err != nil {
				rows.Close()
				return b.st, err
			}
			if ttl < 0 {
				ttl = 0
			}
			if !b.add(name, typ, value, uint32(ttl)) {
				b.st.Invalid++
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return b.st, err
		}
	}
	for _, p := range hostsFiles {
		if err := b.hosts(p); err != nil {
			return b.st, fmt.Errorf("hosts file: %w", err)
		}
	}
	z.s.Store(b.s)
	return b.st, nil
}

// AddRecord inserts a record into local_record.
func AddRecord(ctx context.Context, db *sql.DB, name, typ, value string, ttl int) error {
	b := newBuilder()
	if !b.add(name, typ, value, 0) {
		return fmt.Errorf("invalid %s record %q -> %q", typ, name, value)
	}
	_, err := db.ExecContext(ctx, `INSERT INTO local_record(name, type, value, ttl) VALUES (?, ?, ?, ?)`,
		Normalize(name), strings.ToUpper(typ), strings.TrimSpace(value), ttl)
	return err
}

// Lookup answers q from local records. found is false if the name is not
// local (the query should continue down the pipeline). A found answer with no
// RRs means NODATA.
func (z *Zone) Lookup(q dns.Question) (ans Answer, found bool) {
	if z == nil {
		return Answer{}, false
	}
	s := z.s.Load()
	if s == nil {
		return Answer{}, false
	}
	return s.lookup(q.Name, Normalize(q.Name), q.Qtype, 0)
}

func hdr(owner string, t uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: owner, Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
}

func (s *snap) lookup(owner, name string, qt uint16, depth int) (Answer, bool) {
	nr := s.names[name]
	var addr netip.Addr
	var isRev bool
	if qt == dns.TypePTR || qt == dns.TypeANY {
		addr, isRev = ParseReverse(name)
	}
	var auto []ptrRec
	if isRev {
		auto = s.autoPTR[addr]
	}
	if nr == nil && len(auto) == 0 {
		return Answer{}, false
	}
	if nr == nil {
		nr = &nameRecs{}
	}

	var rrs []dns.RR
	addA := func() {
		for _, r := range nr.a {
			rrs = append(rrs, &dns.A{Hdr: hdr(owner, dns.TypeA, r.ttl), A: r.ip.AsSlice()})
		}
	}
	addAAAA := func() {
		for _, r := range nr.aaaa {
			rrs = append(rrs, &dns.AAAA{Hdr: hdr(owner, dns.TypeAAAA, r.ttl), AAAA: r.ip.AsSlice()})
		}
	}
	addPTRs := func() {
		l := append([]ptrRec(nil), nr.ptr...)
		for _, p := range auto {
			l = addPTR(l, p)
		}
		for _, p := range l {
			rrs = append(rrs, &dns.PTR{Hdr: hdr(owner, dns.TypePTR, p.ttl), Ptr: dns.Fqdn(p.target)})
		}
	}

	if nr.cname != "" && (qt == dns.TypeA || qt == dns.TypeAAAA) {
		cn := &dns.CNAME{Hdr: hdr(owner, dns.TypeCNAME, nr.cnameTTL), Target: dns.Fqdn(nr.cname)}
		if depth < 8 {
			if sub, ok := s.lookup(dns.Fqdn(nr.cname), nr.cname, qt, depth+1); ok {
				return Answer{RRs: append([]dns.RR{cn}, sub.RRs...), Chase: sub.Chase}, true
			}
		}
		return Answer{RRs: []dns.RR{cn}, Chase: nr.cname}, true
	}

	switch qt {
	case dns.TypeA:
		addA()
	case dns.TypeAAAA:
		addAAAA()
	case dns.TypeCNAME:
		if nr.cname != "" {
			rrs = append(rrs, &dns.CNAME{Hdr: hdr(owner, dns.TypeCNAME, nr.cnameTTL), Target: dns.Fqdn(nr.cname)})
		}
	case dns.TypePTR:
		addPTRs()
	case dns.TypeANY:
		if nr.cname != "" {
			rrs = append(rrs, &dns.CNAME{Hdr: hdr(owner, dns.TypeCNAME, nr.cnameTTL), Target: dns.Fqdn(nr.cname)})
		}
		addA()
		addAAAA()
		addPTRs()
	}
	return Answer{RRs: rrs}, true
}
