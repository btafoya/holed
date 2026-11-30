package persist

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/btafoya/holed/internal/store"
)

type mem struct{ items []Item }

func (m *mem) Dump() []Item  { return m.items }
func (m *mem) Load(i []Item) { m.items = i }

func TestSaveLoadDropsExpired(t *testing.T) {
	db, err := store.OpenCache(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	src := &mem{items: []Item{
		{Key: "live", Val: []byte("1"), Exp: now.Add(time.Hour)},
		{Key: "dead", Val: []byte("2"), Exp: now.Add(-time.Hour)},
	}}
	if err := Save(context.Background(), db, map[string]Source{"k": src}); err != nil {
		t.Fatal(err)
	}
	dst := &mem{}
	if err := Load(context.Background(), db, map[string]Source{"k": dst}, now); err != nil {
		t.Fatal(err)
	}
	if len(dst.items) != 1 || dst.items[0].Key != "live" || string(dst.items[0].Val) != "1" {
		t.Fatalf("loaded %+v", dst.items)
	}
}
