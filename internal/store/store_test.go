package store

import (
	"path/filepath"
	"testing"
)

func TestGravityAndQueriesMigrate(t *testing.T) {
	dir := t.TempDir()
	g, err := OpenGravity(filepath.Join(dir, "gravity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	var n int
	if err := g.QueryRow(`SELECT count(*) FROM "group"`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("default group: n=%d err=%v", n, err)
	}
	// Reopen: migrations must be idempotent.
	g.Close()
	g2, err := OpenGravity(filepath.Join(dir, "gravity.db"))
	if err != nil {
		t.Fatal(err)
	}
	g2.Close()

	q, err := OpenQueries(filepath.Join(dir, "queries.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if _, err := q.Exec(`INSERT INTO queries(ts,client,domain,qtype,status) VALUES (1,'1.2.3.4','a.com',1,2)`); err != nil {
		t.Fatal(err)
	}
}
