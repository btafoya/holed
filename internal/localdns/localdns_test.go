package localdns

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/store"
)

func TestReverseRoundTrip(t *testing.T) {
	for _, s := range []string{"192.168.1.10", "10.0.0.1", "2001:db8::1", "fe80::abcd:1234"} {
		a := netip.MustParseAddr(s)
		got, ok := ParseReverse(ReverseName(a))
		if !ok || got != a {
			t.Errorf("%s: round trip got %v ok=%v (%s)", s, got, ok, ReverseName(a))
		}
	}
	if ReverseName(netip.MustParseAddr("192.168.1.10")) != "10.1.168.192.in-addr.arpa" {
		t.Error("v4 reverse name wrong")
	}
	for _, bad := range []string{"1.2.3.in-addr.arpa", "example.com", "a.b.ip6.arpa"} {
		if _, ok := ParseReverse(bad); ok {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func newZone(t *testing.T, hosts ...string) (*Zone, Stats) {
	t.Helper()
	db, err := store.OpenGravity(filepath.Join(t.TempDir(), "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	for _, r := range [][4]string{
		{"nas.lan", "A", "192.168.1.10", "30"},
		{"nas.lan", "AAAA", "fd00::10", "30"},
		{"NAS2.lan.", "A", "192.168.1.10", "0"}, // second name for the same IP
		{"alias.lan", "CNAME", "nas.lan", "0"},
		{"ext.lan", "CNAME", "www.example.com", "0"},
		{"printer", "A", "192.168.1.20", "0"}, // single-label name
		{"11.1.168.192.in-addr.arpa", "PTR", "explicit.lan", "0"},
	} {
		var ttl int
		for _, c := range r[3] {
			ttl = ttl*10 + int(c-'0')
		}
		if err := AddRecord(ctx, db, r[0], r[1], r[2], ttl); err != nil {
			t.Fatal(err)
		}
	}
	if err := AddRecord(ctx, db, "bad.lan", "A", "not-an-ip", 0); err == nil {
		t.Fatal("invalid record should be rejected")
	}
	z := &Zone{}
	st, err := z.Reload(ctx, db, hosts)
	if err != nil {
		t.Fatal(err)
	}
	return z, st
}

func q(name string, t uint16) dns.Question {
	return dns.Question{Name: name, Qtype: t, Qclass: dns.ClassINET}
}

func TestLookup(t *testing.T) {
	z, _ := newZone(t)

	a, ok := z.Lookup(q("NAS.lan.", dns.TypeA))
	if !ok || len(a.RRs) != 1 || a.RRs[0].(*dns.A).A.String() != "192.168.1.10" || a.RRs[0].Header().Ttl != 30 {
		t.Fatalf("A: %+v ok=%v", a, ok)
	}
	if a.RRs[0].Header().Name != "NAS.lan." {
		t.Errorf("owner should echo query case, got %s", a.RRs[0].Header().Name)
	}
	if a, ok := z.Lookup(q("nas.lan.", dns.TypeAAAA)); !ok || len(a.RRs) != 1 {
		t.Fatalf("AAAA: %+v", a)
	}
	// Name exists but no such type => NODATA (found, no RRs).
	if a, ok := z.Lookup(q("printer.", dns.TypeAAAA)); !ok || len(a.RRs) != 0 {
		t.Fatalf("NODATA expected: %+v ok=%v", a, ok)
	}
	if a, ok := z.Lookup(q("nas.lan.", dns.TypeMX)); !ok || len(a.RRs) != 0 {
		t.Fatalf("MX should be NODATA: %+v", a)
	}
	// Unknown names fall through.
	if _, ok := z.Lookup(q("unknown.lan.", dns.TypeA)); ok {
		t.Fatal("unknown name must not be found")
	}
	// Single-label hostname.
	if a, ok := z.Lookup(q("printer.", dns.TypeA)); !ok || len(a.RRs) != 1 {
		t.Fatalf("single label: %+v", a)
	}
}

func TestCNAME(t *testing.T) {
	z, _ := newZone(t)
	// Local target: CNAME + A, nothing to chase.
	a, ok := z.Lookup(q("alias.lan.", dns.TypeA))
	if !ok || a.Chase != "" || len(a.RRs) != 2 {
		t.Fatalf("local chain: %+v", a)
	}
	if _, isCN := a.RRs[0].(*dns.CNAME); !isCN {
		t.Fatal("first RR should be the CNAME")
	}
	// External target: CNAME only, with Chase set for the pipeline.
	a, ok = z.Lookup(q("ext.lan.", dns.TypeA))
	if !ok || a.Chase != "www.example.com" || len(a.RRs) != 1 {
		t.Fatalf("external chain: %+v", a)
	}
	if a, _ := z.Lookup(q("alias.lan.", dns.TypeCNAME)); len(a.RRs) != 1 {
		t.Fatalf("CNAME query: %+v", a)
	}
}

func TestPTR(t *testing.T) {
	z, _ := newZone(t)
	// Auto PTR: two names share 192.168.1.10.
	a, ok := z.Lookup(q("10.1.168.192.in-addr.arpa.", dns.TypePTR))
	if !ok || len(a.RRs) != 2 {
		t.Fatalf("auto PTR: %+v ok=%v", a, ok)
	}
	got := map[string]bool{}
	for _, rr := range a.RRs {
		got[rr.(*dns.PTR).Ptr] = true
	}
	if !got["nas.lan."] || !got["nas2.lan."] {
		t.Fatalf("targets: %v", got)
	}
	// Explicit PTR.
	if a, ok := z.Lookup(q("11.1.168.192.in-addr.arpa.", dns.TypePTR)); !ok || len(a.RRs) != 1 || a.RRs[0].(*dns.PTR).Ptr != "explicit.lan." {
		t.Fatalf("explicit PTR: %+v", a)
	}
	// IPv6 auto PTR.
	rev := ReverseName(netip.MustParseAddr("fd00::10")) + "."
	if a, ok := z.Lookup(q(rev, dns.TypePTR)); !ok || len(a.RRs) != 1 {
		t.Fatalf("v6 PTR: %+v", a)
	}
	if _, ok := z.Lookup(q("99.1.168.192.in-addr.arpa.", dns.TypePTR)); ok {
		t.Fatal("unknown reverse name must fall through")
	}
}

func TestHostsFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(p, []byte("# c\n127.0.0.1 localhost\n10.9.0.5 box box.lan # inline\n::1 localhost\nnot-an-ip x\n"), 0o600)
	z, st := newZone(t, p)
	if st.HostsEntries != 4 || st.Invalid != 1 {
		t.Fatalf("stats %+v", st)
	}
	if a, ok := z.Lookup(q("box.lan.", dns.TypeA)); !ok || len(a.RRs) != 1 {
		t.Fatalf("hosts A: %+v", a)
	}
	if a, ok := z.Lookup(q("5.0.9.10.in-addr.arpa.", dns.TypePTR)); !ok || len(a.RRs) != 2 {
		t.Fatalf("hosts auto PTR: %+v", a)
	}
	if _, err := (&Zone{}).Reload(context.Background(), nil, []string{"/nonexistent"}); err == nil {
		t.Fatal("missing hosts file should error")
	}
}

func TestNilZone(t *testing.T) {
	var z *Zone
	if _, ok := z.Lookup(q("a.lan.", dns.TypeA)); ok {
		t.Fatal("nil zone has no records")
	}
}
