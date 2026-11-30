package filter

import (
	"context"
	"database/sql"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btafoya/holed/internal/gravity"
	"github.com/btafoya/holed/internal/store"
)

type env struct {
	t   *testing.T
	db  *sql.DB
	dir string
	f   *Filter
}

func newEnv(t *testing.T) *env {
	dir := t.TempDir()
	db, err := store.OpenGravity(filepath.Join(dir, "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &env{t: t, db: db, dir: dir, f: &Filter{}}
}

func (e *env) exec(q string, a ...any) {
	e.t.Helper()
	if _, err := e.db.Exec(q, a...); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

// list writes a list file and registers it.
func (e *env) list(name, content string, typ int) {
	e.t.Helper()
	p := filepath.Join(e.dir, name)
	os.WriteFile(p, []byte(content), 0o600)
	if _, err := gravity.AddAdlistType(context.Background(), e.db, p, "", typ); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) domain(typ int, d string) {
	e.t.Helper()
	e.exec(`INSERT INTO domainlist(type, domain) VALUES (?, ?)`, typ, d)
}

// client adds a client row; expires is unix seconds (0 = never).
func (e *env) client(ip string, enabled bool, expires int64) {
	e.t.Helper()
	var exp any
	if expires != 0 {
		exp = expires
	}
	e.exec(`INSERT INTO client(ip, enabled, expires) VALUES (?, ?, ?)`, ip, enabled, exp)
}

func (e *env) build() Stats {
	e.t.Helper()
	ctx := context.Background()
	if _, err := gravity.Update(ctx, e.db, nil, nil); err != nil {
		e.t.Fatal(err)
	}
	st, err := e.f.Reload(ctx, e.db)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *env) check(client, domain string, wantBlocked bool, want Reason) {
	e.t.Helper()
	d := e.f.Decide(netip.MustParseAddr(client), domain)
	if d.Blocked != wantBlocked || d.Reason != want {
		e.t.Errorf("%s %s: got blocked=%v reason=%v, want blocked=%v reason=%v",
			client, domain, d.Blocked, d.Reason, wantBlocked, want)
	}
}

func TestPrecedence(t *testing.T) {
	e := newEnv(t)
	e.list("block.txt", "ads.example.com\nboth.example.com\n", 0)
	e.domain(0, "both.example.com")            // exact allow beats gravity
	e.domain(1, "deny.example.com")            // exact deny
	e.domain(3, `^track[0-9]+\.example\.com$`) // regex deny
	e.domain(3, `\.corp\.example$`)
	e.domain(2, `^safe\.`) // regex allow beats regex deny
	e.domain(1, "allowed-and-denied.example.com")
	e.domain(0, "allowed-and-denied.example.com") // exact allow beats exact deny
	st := e.build()
	if st.ExactAllow != 2 || st.ExactDeny != 2 || st.RegexAllow != 1 || st.RegexDeny != 2 {
		t.Fatalf("stats %+v", st)
	}
	c := "10.0.0.1"
	e.check(c, "ads.example.com", true, ReasonGravity)
	e.check(c, "ADS.Example.COM.", true, ReasonGravity) // normalisation
	e.check(c, "both.example.com", false, ReasonAllowExact)
	e.check(c, "deny.example.com", true, ReasonDenyExact)
	e.check(c, "track42.example.com", true, ReasonDenyRegex)
	e.check(c, "safe.x.corp.example", false, ReasonAllowRegex)
	e.check(c, "x.corp.example", true, ReasonDenyRegex)
	e.check(c, "allowed-and-denied.example.com", false, ReasonAllowExact)
	e.check(c, "clean.example.com", false, ReasonNone)
	e.check(c, "sub.ads.example.com", false, ReasonNone) // gravity is exact-match
}

func TestInvalidRegexSkipped(t *testing.T) {
	e := newEnv(t)
	e.domain(3, `([unclosed`)
	e.domain(1, "x.example.com")
	if st := e.build(); st.InvalidRegex != 1 || st.ExactDeny != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestExemptClients(t *testing.T) {
	e := newEnv(t)
	now := time.Unix(1000, 0)
	e.f.now = func() time.Time { return now }
	e.list("block.txt", "ads.example.com\n", 0)
	e.domain(1, "deny.example.com")
	e.client("192.168.1.0/24", true, 0) // exempt subnet
	e.client("192.168.1.9", false, 0)   // exact address overrides the subnet
	e.client("10.9.9.9", true, 2000)    // exempt until t=2000
	e.client("10.8.8.8", false, 0)      // present but not exempt
	e.build()

	e.check("10.0.0.1", "ads.example.com", true, ReasonGravity)
	e.check("192.168.1.5", "ads.example.com", false, ReasonExempt)
	e.check("192.168.1.5", "deny.example.com", false, ReasonExempt)
	e.check("192.168.1.9", "ads.example.com", true, ReasonGravity)
	e.check("10.8.8.8", "ads.example.com", true, ReasonGravity)

	e.check("10.9.9.9", "ads.example.com", false, ReasonExempt)
	now = time.Unix(2001, 0)
	e.check("10.9.9.9", "ads.example.com", true, ReasonGravity) // expired
}

func TestAntigravityOverridesGravity(t *testing.T) {
	e := newEnv(t)
	e.list("block.txt", "ads.example.com\nok.example.com\n", 0)
	e.list("allow.txt", "ok.example.com\n", 1)
	e.build()
	e.check("10.0.0.1", "ok.example.com", false, ReasonAllowList)
	e.check("10.0.0.1", "ads.example.com", true, ReasonGravity)
}

func TestEnableDisable(t *testing.T) {
	e := newEnv(t)
	e.list("block.txt", "ads.example.com\n", 0)
	now := time.Unix(1000, 0)
	e.f.now = func() time.Time { return now }
	e.build()
	e.check("10.0.0.1", "ads.example.com", true, ReasonGravity)

	e.f.SetEnabled(false)
	e.check("10.0.0.1", "ads.example.com", false, ReasonNone)
	e.f.SetEnabled(true)
	e.check("10.0.0.1", "ads.example.com", true, ReasonGravity)

	e.f.DisableFor(5 * time.Minute)
	e.check("10.0.0.1", "ads.example.com", false, ReasonNone)
	now = now.Add(6 * time.Minute)
	e.check("10.0.0.1", "ads.example.com", true, ReasonGravity) // auto re-enabled
}

func TestNilFilterAllows(t *testing.T) {
	var f *Filter
	if f.Decide(netip.MustParseAddr("1.1.1.1"), "a.com").Blocked {
		t.Fatal("nil filter must allow")
	}
}
