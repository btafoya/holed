package querylog

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/btafoya/holed/internal/store"
)

func TestRecordRecentSummaryPrune(t *testing.T) {
	db, err := store.OpenQueries(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l := New(db)
	now := time.Now()
	l.Record(Entry{TS: now, Client: "10.0.0.1", Domain: "a.example", QType: 1, Status: Forwarded})
	l.Record(Entry{TS: now, Client: "10.0.0.1", Domain: "ads.example", QType: 1, Status: Blocked, ListID: 7})
	l.Record(Entry{TS: now.Add(-48 * time.Hour), Client: "10.0.0.2", Domain: "old.example", QType: 1, Status: Cached})
	l.Close() // flushes

	ctx := context.Background()
	got, err := Recent(ctx, db, Filter{Status: Blocked})
	if err != nil || len(got) != 1 || got[0].Domain != "ads.example" || got[0].ListID != 7 {
		t.Fatalf("Recent blocked = %+v err=%v", got, err)
	}
	all, _ := Recent(ctx, db, Filter{})
	if len(all) != 3 {
		t.Fatalf("Recent all = %d", len(all))
	}
	st, err := Summary(ctx, db, now.Add(-time.Hour), time.Minute, 5)
	if err != nil || st.Total != 2 || st.Blocked != 1 || st.TopBlocked[0].Name != "ads.example" {
		t.Fatalf("Summary = %+v err=%v", st, err)
	}
	n, err := Prune(ctx, db, 24*time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("Prune = %d err=%v", n, err)
	}
}
