package resolver

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/persist"
)

// seen records the (lower-cased) question names a fake server received.
type seen struct {
	mu sync.Mutex
	n  []string
}

func (s *seen) add(q *dns.Msg) {
	s.mu.Lock()
	s.n = append(s.n, strings.ToLower(q.Question[0].Name)+" "+dns.TypeToString[q.Question[0].Qtype])
	s.mu.Unlock()
}

func (s *seen) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.n...)
}

// A strict root only understands minimised queries; the child zone is broken
// for "b.example." (NXDOMAIN) and must be reached through the relaxed fallback.
func TestQNAMEMinimisationAndRelaxedFallback(t *testing.T) {
	port := freePort(t)
	var root, auth seen
	fakeNS(t, "127.0.0.2", port, func(w dns.ResponseWriter, q *dns.Msg) {
		root.add(q)
		m := new(dns.Msg)
		m.SetReply(q)
		if strings.EqualFold(q.Question[0].Name, "example.") {
			m.Ns = []dns.RR{rr(t, "example. 300 NS ns.example.")}
			m.Extra = []dns.RR{rr(t, "ns.example. 300 A 127.0.0.3")}
		} else {
			m.Rcode = dns.RcodeRefused // a full-name query would have leaked
		}
		w.WriteMsg(m)
	})
	fakeNS(t, "127.0.0.3", port, func(w dns.ResponseWriter, q *dns.Msg) {
		auth.add(q)
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		switch strings.ToLower(q.Question[0].Name) {
		case "a.b.example.":
			m.Answer = []dns.RR{rr(t, "a.b.example. 60 A 192.0.2.5")}
		case "c.example.":
			m.Answer = []dns.RR{rr(t, "c.example. 60 NS ns.example.")} // minimised NS at an apex we serve
		case "x.c.example.":
			m.Answer = []dns.RR{rr(t, "x.c.example. 60 A 192.0.2.6")}
		default: // "b.example." NS: this server wrongly says NXDOMAIN for the minimised name
			m.Rcode = dns.RcodeNameError
		}
		w.WriteMsg(m)
	})
	r := &Recursive{Roots: []string{"127.0.0.2:" + port}, Port: port, Timeout: time.Second}
	ctx := context.Background()

	for name, want := range map[string]string{"a.b.example.": "192.0.2.5", "x.c.example.": "192.0.2.6"} {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		resp, err := r.Resolve(ctx, q)
		if err != nil || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != want {
			t.Fatalf("%s: resp=%v err=%v", name, resp, err)
		}
	}
	for _, n := range root.list() {
		if n != "example. NS" {
			t.Errorf("root saw %q; only the TLD label should reach the root", n)
		}
	}
	got := strings.Join(auth.list(), ",")
	for _, want := range []string{"b.example. ns", "a.b.example. a", "c.example. ns", "x.c.example. a"} {
		if !strings.Contains(strings.ToLower(got), want) {
			t.Errorf("auth never saw %q: %s", want, got)
		}
	}
}

func TestMismatchedQuestionCaseRejected(t *testing.T) {
	port := freePort(t)
	fakeNS(t, "127.0.0.2", port, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		m.Question[0].Name = strings.ToLower(q.Question[0].Name) // a forger cannot echo the 0x20 case
		m.Answer = []dns.RR{rr(t, "www.example. 60 A 192.0.2.1")}
		w.WriteMsg(m)
	})
	r := &Recursive{Roots: []string{"127.0.0.2:" + port}, Port: port, Timeout: 500 * time.Millisecond}
	q := new(dns.Msg)
	q.SetQuestion("wWw.ExAmPlE.", dns.TypeA) // plenty of letters: a lowercase echo mismatches with p=1-2^-n
	for range 8 {                            // randomised case could by chance be all lowercase; retry
		if _, err := r.Resolve(context.Background(), q); err != nil {
			return
		}
	}
	t.Fatal("lowercased question echo was always accepted")
}

func TestGlueMustBeInBailiwick(t *testing.T) {
	resp := &dns.Msg{Extra: []dns.RR{rr(t, "ns.evil.net. 60 A 127.0.0.9"), rr(t, "ns.example. 60 A 127.0.0.3")}}
	r := &Recursive{Port: "53"}
	got := r.addrs(context.Background(), resp, "example.", []string{"ns.evil.net.", "ns.example."}, maxNSDeep)
	if len(got) != 1 || got[0] != "127.0.0.3:53" {
		t.Fatalf("addrs = %v", got)
	}
}

func TestSanitizeDropsStrayRecords(t *testing.T) {
	m := &dns.Msg{
		Answer: []dns.RR{
			rr(t, "www.example. 60 CNAME host.example."),
			rr(t, "host.example. 60 A 192.0.2.1"),
			rr(t, "evil.other. 60 A 192.0.2.66"),
		},
		Ns: []dns.RR{rr(t, "example. 60 NS ns.example."), rr(t, "other. 60 NS ns.other.")},
	}
	sanitize(m, "www.example.", "example.")
	if len(m.Answer) != 2 || len(m.Ns) != 1 {
		t.Fatalf("answer=%v ns=%v", m.Answer, m.Ns)
	}

	// ns1.vultr.com appends records for another zone along the CNAME chain;
	// they must be dropped so the chain is re-resolved at the right servers.
	m = &dns.Msg{Answer: []dns.RR{
		rr(t, "www.vultr.com. 300 CNAME www.vultr.com.cdn.cloudflare.net."),
		rr(t, "www.vultr.com.cdn.cloudflare.net. 300 CNAME cloudflare.net."),
		rr(t, "cloudflare.net. 300 A 167.179.118.50"),
	}}
	sanitize(m, "www.vultr.com.", "vultr.com.")
	if len(m.Answer) != 1 {
		t.Fatalf("out-of-zone answers kept: %v", m.Answer)
	}

	// An in-zone record reached only through an out-of-zone hop is dropped too.
	m = &dns.Msg{Answer: []dns.RR{
		rr(t, "a.example. 60 CNAME x.other."),
		rr(t, "x.other. 60 CNAME b.example."),
		rr(t, "b.example. 60 A 192.0.2.66"),
	}}
	sanitize(m, "a.example.", "example.")
	if len(m.Answer) != 1 {
		t.Fatalf("chain through out-of-zone hop kept: %v", m.Answer)
	}
}

func TestNTA(t *testing.T) {
	now := time.Unix(1000, 0)
	n := &NTA{Now: func() time.Time { return now }}
	if n.Match("a.example.") {
		t.Fatal("empty list matched")
	}
	if !n.Set(map[string]time.Time{"Example.com": {}, "temp.org": now.Add(time.Minute)}) {
		t.Fatal("first Set should report a change")
	}
	if n.Set(map[string]time.Time{"example.com": {}, "temp.org": now.Add(time.Minute)}) {
		t.Fatal("identical Set reported a change")
	}
	for name, want := range map[string]bool{"example.com.": true, "WWW.Example.Com": true, "badexample.com.": false, "com.": false, "x.temp.org.": true} {
		if got := n.Match(name); got != want {
			t.Errorf("Match(%q) = %v, want %v", name, got, want)
		}
	}
	now = now.Add(2 * time.Minute)
	if n.Match("x.temp.org.") || !n.Expire() || n.Len() != 1 {
		t.Fatal("expired entry still active")
	}
	var nilNTA *NTA
	if nilNTA.Match("example.com.") || nilNTA.Len() != 0 {
		t.Fatal("nil NTA must match nothing")
	}
}

// A bogus answer is an ErrBogus failure unless its name is under a negative trust anchor.
func TestValidatorBogusClassificationAndNTA(t *testing.T) {
	root, ex := newKey(t, "."), newKey(t, "example.")
	ds := ex.key.ToDS(dns.SHA256)
	m := mapResolver{
		".|DNSKEY":        {Answer: root.sign(t, ".", root.key)},
		"example.|DS":     {Answer: root.sign(t, ".", ds)},
		"example.|DNSKEY": {Answer: ex.sign(t, "example.", ex.key)},
		"example.|A":      {Answer: ex.sign(t, "example.", rr(t, "example. 300 A 192.0.2.1"))},
	}
	m["example.|A"].Answer[0] = rr(t, "example. 300 A 192.0.2.99") // breaks the signature
	anchors := []*dns.DS{root.key.ToDS(dns.SHA256)}
	q := new(dns.Msg)
	q.SetQuestion("example.", dns.TypeA)

	_, err := (&Validator{Inner: m, Anchors: anchors}).Resolve(context.Background(), q)
	if !errors.Is(err, ErrBogus) {
		t.Fatalf("want ErrBogus, got %v", err)
	}

	nta := &NTA{}
	nta.Set(map[string]time.Time{"example.": {}})
	resp, err := (&Validator{Inner: m, Anchors: anchors, NTA: nta}).Resolve(context.Background(), q)
	if err != nil || resp.AuthenticatedData || len(resp.Answer) == 0 {
		t.Fatalf("skipped name: resp=%v err=%v", resp, err)
	}

	// An upstream failure is not a validation failure.
	_, err = (&Validator{Inner: failing{}, Anchors: anchors}).Resolve(context.Background(), q)
	if err == nil || errors.Is(err, ErrBogus) {
		t.Fatalf("upstream failure misclassified: %v", err)
	}
}

type failing struct{}

func (failing) Resolve(context.Context, *dns.Msg) (*dns.Msg, error) { return nil, errors.New("boom") }

func TestPrimingAndRootsDown(t *testing.T) {
	port := freePort(t)
	fakeNS(t, "127.0.0.2", port, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Authoritative = true
		m.Answer = []dns.RR{rr(t, ". 600 NS a.root-servers.test.")}
		m.Extra = []dns.RR{rr(t, "a.root-servers.test. 600 A 127.0.0.3")}
		w.WriteMsg(m)
	})
	r := &Recursive{Roots: []string{"127.0.0.2:" + port}, Port: port, Timeout: 300 * time.Millisecond}
	ttl, err := r.Prime(context.Background())
	if err != nil || ttl != 600*time.Second {
		t.Fatalf("prime: ttl=%v err=%v", ttl, err)
	}
	if _, servers := r.closest("www.example.", dns.TypeA); len(servers) != 1 || servers[0] != "127.0.0.3:"+port {
		t.Fatalf("primed roots not used: %v", servers)
	}
	if !r.Status().RootsOK {
		t.Fatal("roots should be OK")
	}

	dead := &Recursive{Roots: []string{"127.0.0.2:" + freePort(t)}, Timeout: 100 * time.Millisecond}
	if _, err := dead.Prime(context.Background()); err == nil {
		t.Fatal("priming an unreachable root succeeded")
	}
	q := new(dns.Msg)
	q.SetQuestion("www.example.", dns.TypeA)
	start := time.Now()
	if _, err := dead.Resolve(context.Background(), q); !errors.Is(err, errRootsDown) || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("want fast errRootsDown, got %v after %v", err, time.Since(start))
	}
	if dead.Status().RootsOK {
		t.Fatal("status should report roots down")
	}
}

func TestServerOrderPrefersFastAndBacksOffFailing(t *testing.T) {
	r := &Recursive{}
	r.note("slow:53", 120*time.Millisecond, true)
	r.note("fast:53", 5*time.Millisecond, true)
	r.note("dead:53", 0, false)
	got := r.order([]string{"dead:53", "slow:53", "fast:53"})
	if strings.Join(got, ",") != "fast:53,slow:53,dead:53" {
		t.Fatalf("order = %v", got)
	}
}

func TestQueryBudget(t *testing.T) {
	ctx := withBudget(context.Background())
	for i := range maxQueries {
		if err := spend(ctx); err != nil {
			t.Fatalf("spend %d: %v", i, err)
		}
	}
	if !errors.Is(spend(withBudget(ctx)), errBudget) { // nested withBudget must share the same counter
		t.Fatal("budget not enforced")
	}
}

func TestPersistRoundTrip(t *testing.T) {
	r := &Recursive{}
	r.store("example.", []string{"192.0.2.1:53"}, time.Hour)
	items := r.Dump()
	if len(items) != 1 {
		t.Fatalf("dump = %v", items)
	}
	r2 := &Recursive{}
	r2.Load([]persist.Item{items[0]})
	if z, s := r2.closest("www.example.", dns.TypeA); z != "example." || s[0] != "192.0.2.1:53" {
		t.Fatalf("restored cut: %q %v", z, s)
	}

	root, ex := newKey(t, "."), newKey(t, "example.")
	v := &Validator{Inner: mapResolver{
		".|DNSKEY":        {Answer: root.sign(t, ".", root.key)},
		"example.|DS":     {Answer: root.sign(t, ".", ex.key.ToDS(dns.SHA256))},
		"example.|DNSKEY": {Answer: ex.sign(t, "example.", ex.key)},
		"example.|A":      {Answer: ex.sign(t, "example.", rr(t, "example. 300 A 192.0.2.1"))},
	}, Anchors: []*dns.DS{root.key.ToDS(dns.SHA256)}}
	q := new(dns.Msg)
	q.SetQuestion("example.", dns.TypeA)
	if _, err := v.Resolve(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	// A fresh validator restored from the dump validates without asking for keys.
	v2 := &Validator{Inner: failing{}, Anchors: v.Anchors}
	for kind, src := range v.Sources() {
		v2.Sources()[kind].Load(src.Dump())
	}
	if k, d := v2.Sizes(); k == 0 || d == 0 {
		t.Fatalf("restored sizes: keys=%d ds=%d", k, d)
	}
	if _, err := v2.zoneKeys(context.Background(), "example."); err != nil {
		t.Fatalf("restored keys unusable: %v", err)
	}
}
