package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"


	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/querylog"
	"github.com/btafoya/holed/internal/resolver"
	"github.com/btafoya/holed/internal/store"
)

func TestQueriesAreLogged(t *testing.T) {
	up, _ := startUpstream(t)
	db, err := store.OpenQueries(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ql := querylog.New(db)
	h := &Handler{
		Resolver: &resolver.Forwarder{Upstreams: []string{up}, Timeout: time.Second},
		Cache:    cache.New(cache.Config{Size: 10}),
		Queries:  ql,
	}
	s := New(h, nil)
	addr, _ := s.Listen("127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	ask(t, "udp", addr.String(), "log.example.")
	ask(t, "udp", addr.String(), "log.example.")
	cancel()
	<-done
	ql.Close()
	got, err := querylog.Recent(context.Background(), db, querylog.Filter{})
	if err != nil || len(got) != 2 || got[0].Status != querylog.Cached || got[1].Status != querylog.Forwarded || got[1].Domain != "log.example" {
		t.Fatalf("log = %+v err=%v", got, err)
	}
}
