package server

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/resolver"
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
