package localdns

import (
	"context"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/store"
)

type fakeDefault struct{ hits atomic.Int32 }

func (f *fakeDefault) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.hits.Add(1)
	m := new(dns.Msg)
	m.SetReply(q)
	return m, nil
}

func fakeServer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		hits.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String(), &hits
}

func query(c *Conditional, name string, qt uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qt)
	r, err := c.Resolve(context.Background(), q)
	if err != nil {
		panic(err)
	}
	return r
}

func TestConditional(t *testing.T) {
	db, _ := store.OpenGravity(filepath.Join(t.TempDir(), "g.db"))
	defer db.Close()
	lanSrv, lanHits := fakeServer(t)
	subSrv, subHits := fakeServer(t)
	revSrv, revHits := fakeServer(t)
	ctx := context.Background()
	for _, r := range [][2]string{
		{"lan", lanSrv}, {"sub.lan", subSrv}, {"192.168.1.0/24", revSrv},
	} {
		if err := AddConditional(ctx, db, r[0], r[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := AddConditional(ctx, db, "x.example", "not a server"); err == nil {
		t.Fatal("invalid server should be rejected")
	}
	def := &fakeDefault{}
	c := &Conditional{Default: def, BogusPriv: true}
	if n, bad, err := c.Reload(ctx, db); err != nil || n != 3 || bad != 0 {
		t.Fatalf("reload n=%d bad=%d err=%v", n, bad, err)
	}

	query(c, "host.lan.", dns.TypeA)                   // -> lan
	query(c, "deep.host.sub.lan.", dns.TypeA)          // longest suffix -> sub.lan
	query(c, "5.1.168.192.in-addr.arpa.", dns.TypePTR) // CIDR -> reverse server
	query(c, "example.com.", dns.TypeA)                // -> default
	if lanHits.Load() != 1 || subHits.Load() != 1 || revHits.Load() != 1 || def.hits.Load() != 1 {
		t.Fatalf("routing: lan=%d sub=%d rev=%d def=%d", lanHits.Load(), subHits.Load(), revHits.Load(), def.hits.Load())
	}

	// Bogus-priv: private reverse with no rule never leaves.
	r := query(c, "9.0.0.10.in-addr.arpa.", dns.TypePTR)
	if r.Rcode != dns.RcodeNameError || def.hits.Load() != 1 {
		t.Fatalf("bogus-priv: rcode=%d defhits=%d", r.Rcode, def.hits.Load())
	}
	// Public reverse still goes to the default resolver.
	query(c, "8.8.8.8.in-addr.arpa.", dns.TypePTR)
	if def.hits.Load() != 2 {
		t.Fatal("public PTR should be forwarded")
	}
	c.BogusPriv = false
	query(c, "9.0.0.10.in-addr.arpa.", dns.TypePTR)
	if def.hits.Load() != 3 {
		t.Fatal("bogus-priv disabled: PTR should be forwarded")
	}
}
