package store

import (
	"path/filepath"
	"testing"
)

// A database from the group era keeps its rules and clients; clients start non-exempt.
func TestGroupsDroppedKeepsData(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	old := len(GravityMigrations) - 1
	if err := Migrate(db, GravityMigrations[:old]); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO "group"(id, name) VALUES (1, 'kids')`,
		`INSERT INTO domainlist(type, domain) VALUES (1, 'x.example')`,
		`INSERT INTO domainlist_by_group VALUES (1, 1)`,
		`INSERT INTO client(ip) VALUES ('10.0.0.1')`,
		`INSERT INTO client_by_group VALUES (1, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	if err := Migrate(db, GravityMigrations); err != nil {
		t.Fatal(err)
	}
	var doms, on int
	if err := db.QueryRow(`SELECT (SELECT count(*) FROM domainlist), (SELECT count(*) FROM client WHERE enabled = 1)`).Scan(&doms, &on); err != nil || doms != 1 || on != 0 {
		t.Fatalf("domains=%d exempt=%d err=%v", doms, on, err)
	}
}

func TestGravityAndQueriesMigrate(t *testing.T) {
	dir := t.TempDir()
	g, err := OpenGravity(filepath.Join(dir, "gravity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	var n int
	if err := g.QueryRow(`SELECT count(*) FROM client WHERE enabled = 1`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("client table: n=%d err=%v", n, err)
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
