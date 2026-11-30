package cache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func query(name string, t uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), t)
	return m
}

func answer(q *dns.Msg, ttl uint32) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(q)
	r.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   []byte{1, 2, 3, 4},
	}}
	return r
}

func TestPositiveAndExpiry(t *testing.T) {
	c := New(Config{Size: 100})
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	q := query("Example.COM", dns.TypeA)
	c.Put(q, answer(q, 60))

	now = now.Add(20 * time.Second)
	got := c.Get(query("example.com", dns.TypeA)) // case-insensitive key
	if got == nil || got.Answer[0].Header().Ttl != 40 {
		t.Fatalf("want ttl 40, got %+v", got)
	}
	now = now.Add(41 * time.Second)
	if c.Get(q) != nil {
		t.Fatal("entry should have expired")
	}
}

// A CD=1 answer is unvalidated and must not be served to a validating client.
func TestCheckingDisabledIsSeparateKey(t *testing.T) {
	c := New(Config{Size: 100})
	cd := query("example.com", dns.TypeA)
	cd.CheckingDisabled = true
	c.Put(cd, answer(cd, 60))
	if c.Get(query("example.com", dns.TypeA)) != nil {
		t.Fatal("CD=1 entry served to CD=0 query")
	}
	if c.Get(cd) == nil {
		t.Fatal("CD=1 entry not served to CD=1 query")
	}
}

func TestNegativeCaching(t *testing.T) {
	c := New(Config{Size: 100})
	q := query("nx.example.com", dns.TypeA)
	r := new(dns.Msg)
	r.SetRcode(q, dns.RcodeNameError)
	r.Ns = []dns.RR{&dns.SOA{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:  "ns.", Mbox: "m.", Minttl: 30,
	}}
	c.Put(q, r)
	got := c.Get(q)
	if got == nil || got.Rcode != dns.RcodeNameError {
		t.Fatal("NXDOMAIN should be cached")
	}
	// No SOA => not cacheable.
	q2 := query("nosoa.example.com", dns.TypeA)
	r2 := new(dns.Msg)
	r2.SetRcode(q2, dns.RcodeNameError)
	c.Put(q2, r2)
	if c.Get(q2) != nil {
		t.Fatal("negative reply without SOA must not be cached")
	}
}

func TestNotCached(t *testing.T) {
	c := New(Config{Size: 100})
	q := query("a.com", dns.TypeA)
	sf := new(dns.Msg)
	sf.SetRcode(q, dns.RcodeServerFailure)
	c.Put(q, sf)
	tc := answer(q, 60)
	tc.Truncated = true
	c.Put(q, tc)
	if c.Len() != 0 {
		t.Fatal("SERVFAIL/truncated must not be cached")
	}
}

func TestClampAndEviction(t *testing.T) {
	c := New(Config{Size: numShards, MaxTTL: 10 * time.Second}) // 1 per shard
	now := time.Unix(0, 0)
	c.now = func() time.Time { return now }
	q := query("a.com", dns.TypeA)
	c.Put(q, answer(q, 3600))
	now = now.Add(11 * time.Second)
	if c.Get(q) != nil {
		t.Fatal("max TTL clamp not applied")
	}
	for i := 0; i < 200; i++ {
		qq := query(string(rune('a'+i%26))+string(rune('a'+i/26))+".com", dns.TypeA)
		c.Put(qq, answer(qq, 60))
	}
	if c.Len() > numShards {
		t.Fatalf("cache exceeded capacity: %d", c.Len())
	}
}

func TestNilCache(t *testing.T) {
	var c *Cache
	q := query("a.com", dns.TypeA)
	c.Put(q, answer(q, 60))
	if c.Get(q) != nil || c.Len() != 0 {
		t.Fatal("nil cache must be a no-op")
	}
}

func TestServeStaleWindow(t *testing.T) {
	c := New(Config{Size: 100, StaleWindow: time.Hour})
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	q := query("a.example", dns.TypeA)
	c.Put(q, answer(q, 60))
	if c.GetStale(q) != nil {
		t.Fatal("fresh entry is not stale")
	}
	now = now.Add(90 * time.Second)
	if c.Get(q) != nil {
		t.Fatal("expired entry served as fresh")
	}
	s := c.GetStale(q)
	if s == nil || s.Answer[0].Header().Ttl != StaleTTL {
		t.Fatalf("stale = %+v", s)
	}
	now = now.Add(2 * time.Hour)
	if c.GetStale(q) != nil {
		t.Fatal("served past the stale window")
	}
	if New(Config{Size: 10}).GetStale(q) != nil {
		t.Fatal("stale disabled by default")
	}
}

func TestPrefetchSignalsOncePopularAndNearExpiry(t *testing.T) {
	c := New(Config{Size: 100})
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	q := query("a.example", dns.TypeA)
	c.Put(q, answer(q, 100))
	for i := range PrefetchHits {
		if _, r := c.GetEx(q); r {
			t.Fatalf("hit %d: refresh while far from expiry", i)
		}
	}
	now = now.Add(95 * time.Second) // last 10% of 100s
	if _, r := c.GetEx(q); !r {
		t.Fatal("popular entry near expiry not flagged")
	}
	if _, r := c.GetEx(q); r {
		t.Fatal("refresh flagged twice")
	}
	c.Put(q, answer(q, 100)) // refreshed: counters reset
	now = now.Add(95 * time.Second)
	if _, r := c.GetEx(q); r {
		t.Fatal("unpopular entry flagged")
	}
}

func TestFlushAndDumpLoad(t *testing.T) {
	c := New(Config{Size: 100, StaleWindow: time.Hour})
	q := query("a.example", dns.TypeA)
	c.Put(q, answer(q, 300))
	items := c.Dump()
	if len(items) != 1 {
		t.Fatalf("dump: %d items", len(items))
	}
	c2 := New(Config{Size: 100, StaleWindow: time.Hour})
	c2.Load(items)
	if got := c2.Get(q); got == nil || got.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Fatalf("restored = %+v", got)
	}
	c2.Flush()
	if c2.Len() != 0 || c2.Get(q) != nil {
		t.Fatal("flush left entries")
	}
}
