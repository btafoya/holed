package server

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/filter"
	"github.com/btafoya/holed/internal/gravity"
	"github.com/btafoya/holed/internal/localdns"
	"github.com/btafoya/holed/internal/resolver"
	"github.com/btafoya/holed/internal/store"
)

// startUpstream runs a fake authoritative server answering A queries with
// 192.0.2.1 and counting hits.
func startUpstream(t *testing.T) (addr string, hits *atomic.Int32) {
	t.Helper()
	hits = new(atomic.Int32)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.1").To4(),
		}}
		w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String(), hits
}

func startHoled(t *testing.T, upstreams ...string) string {
	t.Helper()
	h := &Handler{
		Resolver: &resolver.Forwarder{Upstreams: upstreams, Timeout: 500 * time.Millisecond},
		Cache:    cache.New(cache.Config{Size: 100}),
	}
	s := New(h, nil)
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("server did not shut down")
		}
	})
	return addr.String()
}

func ask(t *testing.T, network, addr, name string) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	c := &dns.Client{Net: network, Timeout: 2 * time.Second}
	r, _, err := c.Exchange(q, addr)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestForwardAndCache(t *testing.T) {
	up, hits := startUpstream(t)
	addr := startHoled(t, up)
	for _, nw := range []string{"udp", "tcp", "udp"} {
		r := ask(t, nw, addr, "example.com.")
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatalf("%s: bad reply %v", nw, r)
		}
		if !r.RecursionAvailable {
			t.Error("RA not set")
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("upstream hit %d times, want 1 (cached)", n)
	}
}

func TestFailoverToSecondUpstream(t *testing.T) {
	up, hits := startUpstream(t)
	dead := "127.0.0.1:1" // nothing listening
	addr := startHoled(t, dead, up)
	r := ask(t, "udp", addr, "failover.example.")
	if r.Rcode != dns.RcodeSuccess || hits.Load() != 1 {
		t.Fatalf("failover failed: rcode=%d hits=%d", r.Rcode, hits.Load())
	}
}

func TestServfailWhenAllUpstreamsDown(t *testing.T) {
	addr := startHoled(t, "127.0.0.1:1")
	r := ask(t, "udp", addr, "down.example.")
	if r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("want SERVFAIL, got %d", r.Rcode)
	}
}

func TestAllowNets(t *testing.T) {
	h := &Handler{Allow: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	q := new(dns.Msg)
	q.SetQuestion("a.example.", dns.TypeA)
	if r, _ := h.handle(netip.MustParseAddr("192.0.2.1"), q); r.Rcode != dns.RcodeRefused {
		t.Fatalf("outside allow list: rcode %d, want REFUSED", r.Rcode)
	}
	if !h.allowed(netip.MustParseAddr("10.1.2.3")) {
		t.Fatal("inside allow list refused")
	}
	if !(&Handler{}).allowed(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("empty allow list must allow all")
	}
}

func TestUnsupportedOpcode(t *testing.T) {
	up, _ := startUpstream(t)
	addr := startHoled(t, up)
	q := new(dns.Msg)
	q.SetQuestion("a.example.", dns.TypeA)
	q.Opcode = dns.OpcodeUpdate
	r, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(q, addr)
	if err != nil || r.Rcode != dns.RcodeNotImplemented {
		t.Fatalf("want NOTIMP, got %v err=%v", r, err)
	}
}

// --- Phase 3: blocking ---

func startFiltered(t *testing.T, mode string, lists map[string]string, upstreams ...string) (string, *filter.Filter) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.OpenGravity(filepath.Join(dir, "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for name, content := range lists {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o600)
		if _, err := gravity.AddAdlist(context.Background(), db, p, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gravity.Update(context.Background(), db, nil, nil); err != nil {
		t.Fatal(err)
	}
	flt := &filter.Filter{}
	if _, err := flt.Reload(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	h := &Handler{
		Resolver: &resolver.Forwarder{Upstreams: upstreams, Timeout: 500 * time.Millisecond},
		Cache:    cache.New(cache.Config{Size: 100}),
		Filter:   flt,
		Block:    Blocker{Mode: mode, IPv4: netip.MustParseAddr("203.0.113.9")},
	}
	s := New(h, nil)
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return addr.String(), flt
}

func askType(t *testing.T, addr, name string, qt uint16) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qt)
	r, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(q, addr)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBlockModes(t *testing.T) {
	up, hits := startUpstream(t)
	lists := map[string]string{"l.txt": "ads.example.com\n"}
	cases := []struct {
		mode  string
		qtype uint16
		rcode int
		ans   string // expected rdata, "" for none
	}{
		{"null", dns.TypeA, dns.RcodeSuccess, "0.0.0.0"},
		{"null", dns.TypeAAAA, dns.RcodeSuccess, "::"},
		{"null", dns.TypeMX, dns.RcodeSuccess, ""},
		{"nxdomain", dns.TypeA, dns.RcodeNameError, ""},
		{"nodata", dns.TypeA, dns.RcodeSuccess, ""},
		{"refused", dns.TypeA, dns.RcodeRefused, ""},
		{"ip", dns.TypeA, dns.RcodeSuccess, "203.0.113.9"},
		{"ip", dns.TypeAAAA, dns.RcodeSuccess, ""}, // no IPv6 configured
	}
	for _, c := range cases {
		addr, _ := startFiltered(t, c.mode, lists, up)
		r := askType(t, addr, "ads.example.com.", c.qtype)
		got := ""
		if len(r.Answer) == 1 {
			switch a := r.Answer[0].(type) {
			case *dns.A:
				got = a.A.String()
			case *dns.AAAA:
				got = a.AAAA.String()
			}
		}
		if r.Rcode != c.rcode || got != c.ans || (c.ans == "" && len(r.Answer) != 0) {
			t.Errorf("%s/%d: rcode=%d answer=%q (%v)", c.mode, c.qtype, r.Rcode, got, r.Answer)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("blocked queries must not reach the upstream (%d hits)", hits.Load())
	}
}

func TestUnblockedPassesThroughAndToggle(t *testing.T) {
	up, hits := startUpstream(t)
	addr, flt := startFiltered(t, "null", map[string]string{"l.txt": "ads.example.com\n"}, up)
	if r := askType(t, addr, "fine.example.com.", dns.TypeA); len(r.Answer) != 1 || hits.Load() != 1 {
		t.Fatalf("clean domain should be forwarded: %v", r)
	}
	flt.SetEnabled(false)
	r := askType(t, addr, "ads.example.com.", dns.TypeA)
	if a, ok := r.Answer[0].(*dns.A); !ok || a.A.String() != "192.0.2.1" {
		t.Fatalf("blocking disabled should forward, got %v", r.Answer)
	}
}

func TestCNAMEInspection(t *testing.T) {
	// Upstream answers every A query with a CNAME to tracker.example.net.
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{&dns.CNAME{
			Hdr:    dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: "Tracker.Example.Net.",
		}}
		w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })

	addr, _ := startFiltered(t, "nxdomain", map[string]string{"l.txt": "tracker.example.net\n"}, pc.LocalAddr().String())
	for i := 0; i < 2; i++ { // second pass exercises the cached-response path
		r := askType(t, addr, "innocent.example.com.", dns.TypeA)
		if r.Rcode != dns.RcodeNameError {
			t.Fatalf("pass %d: CNAME to blocked target should be blocked, rcode=%d", i, r.Rcode)
		}
	}
}

type cnameResolver struct{}

func (cnameResolver) Resolve(_ context.Context, r *dns.Msg) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Answer = []dns.RR{&dns.CNAME{
		Hdr:    dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
		Target: "tracker.example.net.",
	}}
	return m, nil
}

// An exempt client skips filtering, including CNAME-target inspection; others do not.
func TestExemptClientSkipsFilterAndCNAME(t *testing.T) {
	dir := t.TempDir()
	db, err := store.OpenGravity(filepath.Join(dir, "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := filepath.Join(dir, "l.txt")
	os.WriteFile(p, []byte("tracker.example.net\n"), 0o600)
	ctx := context.Background()
	if _, err := gravity.AddAdlist(ctx, db, p, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO client(ip, enabled) VALUES ('10.0.0.5', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := gravity.Update(ctx, db, nil, nil); err != nil {
		t.Fatal(err)
	}
	flt := &filter.Filter{}
	if _, err := flt.Reload(ctx, db); err != nil {
		t.Fatal(err)
	}
	h := &Handler{Resolver: cnameResolver{}, Filter: flt, Block: Blocker{Mode: "nxdomain"}}
	q := new(dns.Msg)
	q.SetQuestion("innocent.example.com.", dns.TypeA)
	if r, _ := h.handle(netip.MustParseAddr("10.0.0.5"), q); r.Rcode != dns.RcodeNameError {
		t.Fatalf("disabled exemption must still filter: want NXDOMAIN, got rcode %d", r.Rcode)
	}
	if _, err := db.Exec(`UPDATE client SET enabled = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := flt.Reload(ctx, db); err != nil {
		t.Fatal(err)
	}
	r, out := h.handle(netip.MustParseAddr("10.0.0.5"), q)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || out.reason != filter.ReasonExempt {
		t.Fatalf("exempt client should resolve the CNAME: rcode=%d answers=%d reason=%v", r.Rcode, len(r.Answer), out.reason)
	}
	if r, _ := h.handle(netip.MustParseAddr("10.0.0.6"), q); r.Rcode != dns.RcodeNameError {
		t.Fatalf("other client must be filtered: rcode %d", r.Rcode)
	}
}

// --- Phase 4: local DNS and conditional forwarding ---

func startLocal(t *testing.T, records [][3]string, conds [][2]string, blocklist string, upstream string) string {
	t.Helper()
	dir := t.TempDir()
	db, err := store.OpenGravity(filepath.Join(dir, "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	for _, r := range records {
		if err := localdns.AddRecord(ctx, db, r[0], r[1], r[2], 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range conds {
		if err := localdns.AddConditional(ctx, db, c[0], c[1]); err != nil {
			t.Fatal(err)
		}
	}
	if blocklist != "" {
		p := filepath.Join(dir, "l.txt")
		os.WriteFile(p, []byte(blocklist), 0o600)
		gravity.AddAdlist(ctx, db, p, "")
		gravity.Update(ctx, db, nil, nil)
	}
	zone := &localdns.Zone{}
	if _, err := zone.Reload(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	cond := &localdns.Conditional{
		Default:   &resolver.Forwarder{Upstreams: []string{upstream}, Timeout: 500 * time.Millisecond},
		BogusPriv: true,
		Timeout:   500 * time.Millisecond,
	}
	if _, _, err := cond.Reload(ctx, db); err != nil {
		t.Fatal(err)
	}
	flt := &filter.Filter{}
	flt.Reload(ctx, db)
	h := &Handler{Resolver: cond, Local: zone, Filter: flt, Cache: cache.New(cache.Config{Size: 100}),
		Block: Blocker{Mode: "nxdomain"}}
	s := New(h, nil)
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Serve(cctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return addr.String()
}

func TestLocalRecordsBypassUpstreamAndBlocklist(t *testing.T) {
	up, hits := startUpstream(t)
	addr := startLocal(t,
		[][3]string{{"nas.lan", "A", "192.168.1.10"}, {"blocked.example.com", "A", "10.0.0.7"}},
		nil, "blocked.example.com\n", up)

	r := askType(t, addr, "nas.lan.", dns.TypeA)
	if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.168.1.10" || !r.Authoritative {
		t.Fatalf("local A: %v", r)
	}
	// Local records win over a blocklist entry for the same name.
	r = askType(t, addr, "blocked.example.com.", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "10.0.0.7" {
		t.Fatalf("local should beat blocklist: %v", r)
	}
	// Auto PTR and NODATA.
	r = askType(t, addr, "10.1.168.192.in-addr.arpa.", dns.TypePTR)
	if len(r.Answer) != 1 || r.Answer[0].(*dns.PTR).Ptr != "nas.lan." {
		t.Fatalf("PTR: %v", r)
	}
	r = askType(t, addr, "nas.lan.", dns.TypeAAAA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatalf("NODATA: %v", r)
	}
	if hits.Load() != 0 {
		t.Fatalf("local answers must not reach upstream (%d)", hits.Load())
	}
}

func TestLocalCNAMEToExternalIsResolved(t *testing.T) {
	up, hits := startUpstream(t)
	addr := startLocal(t, [][3]string{{"app.lan", "CNAME", "svc.example.org"}}, nil, "", up)
	r := askType(t, addr, "app.lan.", dns.TypeA)
	if len(r.Answer) != 2 || hits.Load() != 1 {
		t.Fatalf("expected CNAME + upstream A (hits=%d): %v", hits.Load(), r)
	}
	if _, ok := r.Answer[0].(*dns.CNAME); !ok {
		t.Fatalf("first answer should be the CNAME: %v", r.Answer)
	}
	if a, ok := r.Answer[1].(*dns.A); !ok || a.A.String() != "192.0.2.1" {
		t.Fatalf("second answer should be upstream A: %v", r.Answer)
	}
}

func TestLocalCNAMEToBlockedTarget(t *testing.T) {
	up, hits := startUpstream(t)
	addr := startLocal(t, [][3]string{{"app.lan", "CNAME", "ads.example.net"}}, nil, "ads.example.net\n", up)
	r := askType(t, addr, "app.lan.", dns.TypeA)
	if r.Rcode != dns.RcodeNameError || hits.Load() != 0 {
		t.Fatalf("blocked CNAME target: rcode=%d hits=%d", r.Rcode, hits.Load())
	}
}

func TestConditionalForwardingEndToEnd(t *testing.T) {
	up, upHits := startUpstream(t)
	lan, lanHits := startUpstream(t)
	addr := startLocal(t, nil, [][2]string{{"corp", lan}}, "", up)
	askType(t, addr, "svc.corp.", dns.TypeA)
	askType(t, addr, "example.com.", dns.TypeA)
	if lanHits.Load() != 1 || upHits.Load() != 1 {
		t.Fatalf("lan=%d up=%d", lanHits.Load(), upHits.Load())
	}
	r := askType(t, addr, "77.0.0.10.in-addr.arpa.", dns.TypePTR) // bogus-priv
	if r.Rcode != dns.RcodeNameError || upHits.Load() != 1 {
		t.Fatalf("bogus-priv PTR: rcode=%d uphits=%d", r.Rcode, upHits.Load())
	}
}
