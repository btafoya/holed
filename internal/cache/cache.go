// Package cache implements a sharded, TTL-aware LRU cache for DNS responses,
// including negative caching (RFC 2308).
package cache

import (
	"container/list"
	"hash/fnv"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const numShards = 16

// Config controls cache size and TTL clamping.
type Config struct {
	Size   int           // total entries; <= 0 disables the cache
	MinTTL time.Duration // lower bound on entry lifetime
	MaxTTL time.Duration // upper bound on entry lifetime (0 = unbounded)
}

type entry struct {
	key     string
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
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
	do := "0"
	if o := q.IsEdns0(); o != nil && o.Do() {
		do = "1"
	}
	return strings.ToLower(qq.Name) + "|" + strconv.Itoa(int(qq.Qtype)) + "|" + strconv.Itoa(int(qq.Qclass)) + "|" + do, true
}

func (c *Cache) shardFor(key string) *shard {
	h := fnv.New32a()
	h.Write([]byte(key))
	return c.shards[h.Sum32()%numShards]
}

// Get returns a cached response for q with TTLs decremented, or nil.
// The returned message is a private copy.
func (c *Cache) Get(q *dns.Msg) *dns.Msg {
	if c == nil {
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
	if !now.Before(e.expires) {
		s.ll.Remove(el)
		delete(s.m, key)
		s.mu.Unlock()
		return nil
	}
	s.ll.MoveToFront(el)
	msg := e.msg.Copy()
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
	return msg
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
