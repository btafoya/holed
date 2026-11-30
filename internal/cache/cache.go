// Package cache implements a sharded, TTL-aware LRU cache for DNS responses,
// including negative caching (RFC 2308).
package cache

import (
	"container/list"
	"encoding/json"
	"hash/fnv"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/persist"
)

const numShards = 16

// Config controls cache size and TTL clamping.
type Config struct {
	Size   int           // total entries; <= 0 disables the cache
	MinTTL time.Duration // lower bound on entry lifetime
	MaxTTL time.Duration // upper bound on entry lifetime (0 = unbounded)
	// StaleWindow keeps expired entries for GetStale (RFC 8767); 0 disables.
	StaleWindow time.Duration
}

// Prefetch policy: an entry hit PrefetchHits times that is in the last
// PrefetchFrac of its lifetime is reported for refresh by GetEx.
const (
	PrefetchHits = 3
	PrefetchFrac = 10 // 1/10 of the lifetime
	StaleTTL     = 30 // seconds, TTL on stale answers
)

type entry struct {
	key         string
	msg         *dns.Msg
	stored      time.Time
	expires     time.Time
	hits        int
	prefetching bool
}

type shard struct {
	mu  sync.Mutex
	ll  *list.List
	m   map[string]*list.Element
	cap int
}

// Cache is safe for concurrent use. A nil *Cache is a valid disabled cache.
type Cache struct {
	cfg    Config
	shards [numShards]*shard
	now    func() time.Time
}

// New returns a cache, or nil (disabled) if cfg.Size <= 0.
func New(cfg Config) *Cache {
	if cfg.Size <= 0 {
		return nil
	}
	c := &Cache{cfg: cfg, now: time.Now}
	per := (cfg.Size + numShards - 1) / numShards
	for i := range c.shards {
		c.shards[i] = &shard{ll: list.New(), m: make(map[string]*list.Element), cap: per}
	}
	return c
}

func keyOf(q *dns.Msg) (string, bool) {
	if len(q.Question) != 1 {
		return "", false
	}
	qq := q.Question[0]
	do, cd := "0", "0"
	if o := q.IsEdns0(); o != nil && o.Do() {
		do = "1"
	}
	if q.CheckingDisabled { // unvalidated answers must never serve validating clients
		cd = "1"
	}
	return strings.ToLower(qq.Name) + "|" + strconv.Itoa(int(qq.Qtype)) + "|" + strconv.Itoa(int(qq.Qclass)) + "|" + do + cd, true
}

func (c *Cache) shardFor(key string) *shard {
	h := fnv.New32a()
	h.Write([]byte(key))
	return c.shards[h.Sum32()%numShards]
}

// Get returns a cached response for q with TTLs decremented, or nil.
// The returned message is a private copy.
func (c *Cache) Get(q *dns.Msg) *dns.Msg {
	m, _ := c.GetEx(q)
	return m
}

// GetEx is Get that also reports whether the entry is popular and close to
// expiry, so the caller should refresh it in the background. It reports true
// once per entry lifetime.
func (c *Cache) GetEx(q *dns.Msg) (msg *dns.Msg, refresh bool) {
	if c == nil {
		return nil, false
	}
	key, ok := keyOf(q)
	if !ok {
		return nil, false
	}
	s := c.shardFor(key)
	now := c.now()
	s.mu.Lock()
	el, ok := s.m[key]
	if !ok {
		s.mu.Unlock()
		return nil, false
	}
	e := el.Value.(*entry)
	if !now.Before(e.expires) {
		if !now.Before(e.expires.Add(c.cfg.StaleWindow)) { // past the stale window too
			s.ll.Remove(el)
			delete(s.m, key)
		}
		s.mu.Unlock()
		return nil, false
	}
	s.ll.MoveToFront(el)
	e.hits++
	if !e.prefetching && e.hits >= PrefetchHits && e.expires.Sub(now) < e.expires.Sub(e.stored)/PrefetchFrac {
		e.prefetching, refresh = true, true
	}
	msg = e.msg.Copy()
	stored := e.stored
	s.mu.Unlock()

	elapsed := uint32(now.Sub(stored) / time.Second)
	for _, sec := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range sec {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > elapsed {
				h.Ttl -= elapsed
			} else {
				h.Ttl = 1
			}
		}
	}
	return msg, refresh
}

// GetStale returns an expired entry still inside the stale window with every
// TTL set to StaleTTL (RFC 8767), or nil.
func (c *Cache) GetStale(q *dns.Msg) *dns.Msg {
	if c == nil || c.cfg.StaleWindow <= 0 {
		return nil
	}
	key, ok := keyOf(q)
	if !ok {
		return nil
	}
	s := c.shardFor(key)
	now := c.now()
	s.mu.Lock()
	el, ok := s.m[key]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	e := el.Value.(*entry)
	if now.Before(e.expires) || !now.Before(e.expires.Add(c.cfg.StaleWindow)) {
		s.mu.Unlock()
		return nil
	}
	msg := e.msg.Copy()
	s.mu.Unlock()
	for _, sec := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype != dns.TypeOPT {
				rr.Header().Ttl = StaleTTL
			}
		}
	}
	return msg
}

// Flush drops every entry.
func (c *Cache) Flush() {
	if c == nil {
		return
	}
	for _, s := range c.shards {
		s.mu.Lock()
		s.ll.Init()
		clear(s.m)
		s.mu.Unlock()
	}
}

// Put stores resp as the answer to q if it is cacheable.
func (c *Cache) Put(q, resp *dns.Msg) {
	if c == nil || resp == nil || !resp.Response || resp.Truncated {
		return
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return
	}
	key, ok := keyOf(q)
	if !ok {
		return
	}
	ttl, ok := ttlOf(resp)
	if !ok {
		return
	}
	d := time.Duration(ttl) * time.Second
	if d < c.cfg.MinTTL {
		d = c.cfg.MinTTL
	}
	if c.cfg.MaxTTL > 0 && d > c.cfg.MaxTTL {
		d = c.cfg.MaxTTL
	}
	if d <= 0 {
		return
	}
	now := c.now()
	e := &entry{key: key, msg: resp.Copy(), stored: now, expires: now.Add(d)}

	s := c.shardFor(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.m[key]; ok {
		el.Value = e
		s.ll.MoveToFront(el)
		return
	}
	s.m[key] = s.ll.PushFront(e)
	for s.ll.Len() > s.cap {
		old := s.ll.Back()
		s.ll.Remove(old)
		delete(s.m, old.Value.(*entry).key)
	}
}

// Len returns the number of cached entries.
func (c *Cache) Len() int {
	if c == nil {
		return 0
	}
	n := 0
	for _, s := range c.shards {
		s.mu.Lock()
		n += s.ll.Len()
		s.mu.Unlock()
	}
	return n
}

// ttlOf computes the cache lifetime in seconds: the minimum RR TTL for
// positive answers, or the SOA-derived negative TTL (RFC 2308).
func ttlOf(resp *dns.Msg) (uint32, bool) {
	min := ^uint32(0)
	found := false
	note := func(t uint32) {
		found = true
		if t < min {
			min = t
		}
	}
	for _, rr := range resp.Answer {
		note(rr.Header().Ttl)
	}
	negative := len(resp.Answer) == 0 || resp.Rcode == dns.RcodeNameError
	if negative {
		var soa *dns.SOA
		for _, rr := range resp.Ns {
			if s, ok := rr.(*dns.SOA); ok {
				soa = s
				break
			}
		}
		if soa == nil {
			return 0, false
		}
		t := soa.Hdr.Ttl
		if soa.Minttl < t {
			t = soa.Minttl
		}
		note(t)
	}
	if !found {
		return 0, false
	}
	return min, true
}

type dumped struct {
	Stored  int64  `json:"s"` // unix nanoseconds
	Expires int64  `json:"e"`
	Msg     []byte `json:"m"`
}

// Dump implements persist.Source. Entries stay until the end of the stale window.
func (c *Cache) Dump() []persist.Item {
	if c == nil {
		return nil
	}
	var out []persist.Item
	now := c.now()
	for _, s := range c.shards {
		s.mu.Lock()
		for key, el := range s.m {
			e := el.Value.(*entry)
			hard := e.expires.Add(c.cfg.StaleWindow)
			if !now.Before(hard) {
				continue
			}
			wire, err := e.msg.Pack()
			if err != nil {
				continue
			}
			b, err := json.Marshal(dumped{e.stored.UnixNano(), e.expires.UnixNano(), wire})
			if err == nil {
				out = append(out, persist.Item{Key: key, Val: b, Exp: hard})
			}
		}
		s.mu.Unlock()
	}
	return out
}

// Load implements persist.Source.
func (c *Cache) Load(items []persist.Item) {
	if c == nil {
		return
	}
	for _, it := range items {
		var d dumped
		m := new(dns.Msg)
		if json.Unmarshal(it.Val, &d) != nil || m.Unpack(d.Msg) != nil {
			continue
		}
		e := &entry{key: it.Key, msg: m, stored: time.Unix(0, d.Stored), expires: time.Unix(0, d.Expires)}
		s := c.shardFor(it.Key)
		s.mu.Lock()
		if _, ok := s.m[it.Key]; !ok && s.ll.Len() < s.cap {
			s.m[it.Key] = s.ll.PushFront(e)
		}
		s.mu.Unlock()
	}
}
