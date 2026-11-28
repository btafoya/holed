package resolver

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// root(127.0.0.2) -> example.(127.0.0.3) -> www CNAME to other.test.; other.test. is
// delegated by root to 127.0.0.4 without glue for its NS (ns.example. is in example.).
func TestRecursiveReferralsCNAMEAndGlueless(t *testing.T) {
	port := freePort(t)
	fakeNS(t, "127.0.0.2", port, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		switch dns.CanonicalName(q.Question[0].Name) {
		case "www.example.":
			m.Ns = []dns.RR{rr(t, "example. 300 NS ns.example.")}
			m.Extra = []dns.RR{rr(t, "ns.example. 300 A 127.0.0.3")}
		case "other.test.":
			m.Ns = []dns.RR{rr(t, "test. 300 NS ns.example.")} // glueless
		case "ns.example.":
			m.Ns = []dns.RR{rr(t, "example. 300 NS ns.example.")}
			m.Extra = []dns.RR{rr(t, "ns.example. 300 A 127.0.0.3")}
		}
		w.WriteMsg(m)
	})
	fakeNS(t, "127.0.0.3", port, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		switch dns.CanonicalName(q.Question[0].Name) {
		case "www.example.":
			m.Answer = []dns.RR{rr(t, "www.example. 60 CNAME other.test.")}
		case "ns.example.":
			m.Answer = []dns.RR{rr(t, "ns.example. 60 A 127.0.0.3")}
		case "other.test.":
			m.Answer = []dns.RR{rr(t, "other.test. 60 A 192.0.2.7")}
		default:
			m.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(m)
	})
	r := &Recursive{Roots: []string{"127.0.0.2:" + port}, Port: port, Timeout: time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	q := new(dns.Msg)
	q.SetQuestion("www.example.", dns.TypeA)
	resp, err := r.Resolve(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 2 || resp.Answer[1].(*dns.A).A.String() != "192.0.2.7" {
		t.Fatalf("answer = %v", resp.Answer)
	}

	q.SetQuestion("nope.example.", dns.TypeA)
	resp, err = r.Resolve(ctx, q)
	if err != nil || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("nxdomain: %v %v", resp, err)
	}
}
