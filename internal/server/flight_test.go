package server

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/cache"
)

type slowResolver struct{ n atomic.Int32 }

func (s *slowResolver) Resolve(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	s.n.Add(1)
	time.Sleep(100 * time.Millisecond)
	m := new(dns.Msg)
	m.SetReply(q)
	return m, nil
}

func TestConcurrentMissesShareOneResolution(t *testing.T) {
	sr := &slowResolver{}
	h := &Handler{Resolver: sr, Cache: cache.New(cache.Config{Size: 10})}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := new(dns.Msg)
			q.SetQuestion("burst.example.", dns.TypeA)
			if _, _, err := h.lookup(q); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := sr.n.Load(); n != 1 {
		t.Fatalf("resolver called %d times, want 1", n)
	}
}
