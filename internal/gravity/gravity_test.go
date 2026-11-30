package gravity

import (
	"cmp"
	"context"
	"fmt"
	"hash/maphash"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/btafoya/holed/internal/store"
)

func parseAll(t *testing.T, in string) (ds []string, valid, invalid int) {
	t.Helper()
	v, i, err := Parse(strings.NewReader(in), func(d string) { ds = append(ds, d) })
	if err != nil {
		t.Fatal(err)
	}
	return ds, v, i
}

func TestParseFormats(t *testing.T) {
	in := `# comment
127.0.0.1 localhost
0.0.0.0 ads.example.com tracker.example.net # inline
::1 ip6-localhost
plain.example.org
UPPER.Example.COM.
||abp.example.com^
||abp2.example.com^$third-party
@@||allowed.example.com^
! abp comment
[Adblock Plus 2.0]
||path.example.com/foo
bad domain here
-bad.example.com
1.2.3.4
single
under_score.example.com
`
	got, valid, invalid := parseAll(t, in)
	want := []string{
		"ads.example.com", "tracker.example.net", "plain.example.org",
		"upper.example.com", "abp.example.com", "abp2.example.com", "under_score.example.com",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("domains\n got %v\nwant %v", got, want)
	}
	if valid != len(want) || invalid != 5 { // path rule, "bad domain here", -bad, 1.2.3.4, single
		t.Fatalf("valid=%d invalid=%d", valid, invalid)
	}
}

func TestUpdateAndMatcher(t *testing.T) {
	var failB atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "0.0.0.0 a.example.com\n0.0.0.0 shared.example.com\n0.0.0.0 a.example.com\n")
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		if failB.Load() {
			http.Error(w, "boom", 500)
			return
		}
		fmt.Fprint(w, "b.example.com\nshared.example.com\n")
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	db, err := store.OpenGravity(filepath.Join(t.TempDir(), "gravity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	idA, _ := AddAdlist(ctx, db, ts.URL+"/a", "")
	idB, _ := AddAdlist(ctx, db, ts.URL+"/b", "")

	res, err := Update(ctx, db, &Fetcher{}, nil)
	if err != nil || res.Failed != 0 || res.Domains != 4 {
		t.Fatalf("update: %+v err=%v", res, err)
	}
	m, err := LoadMatcher(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if m.Len() != 4 {
		t.Fatalf("matcher len %d", m.Len())
	}
	if l := m.Lookup("shared.example.com"); len(l) != 2 {
		t.Fatalf("shared lists: %v", l)
	}
	if l := m.Lookup("a.example.com"); len(l) != 1 || int64(l[0]) != idA {
		t.Fatalf("a lists: %v", l)
	}
	if m.Lookup("sub.a.example.com") != nil || m.Lookup("nope.example.com") != nil {
		t.Fatal("matcher must be exact-match only")
	}

	// List B fails: its previous rows are kept and marked stale.
	failB.Store(true)
	res, err = Update(ctx, db, &Fetcher{}, nil)
	if err != nil || res.Failed != 1 {
		t.Fatalf("update 2: %+v err=%v", res, err)
	}
	var n, status int
	db.QueryRow(`SELECT count(*) FROM gravity WHERE adlist_id=?`, idB).Scan(&n)
	db.QueryRow(`SELECT status FROM adlist WHERE id=?`, idB).Scan(&status)
	if n != 2 || status != StatusStale {
		t.Fatalf("stale handling: rows=%d status=%d", n, status)
	}

	// Disabling a list removes its rows on the next update.
	db.Exec(`UPDATE adlist SET enabled=0 WHERE id=?`, idB)
	if _, err := Update(ctx, db, &Fetcher{}, nil); err != nil {
		t.Fatal(err)
	}
	db.QueryRow(`SELECT count(*) FROM gravity WHERE adlist_id=?`, idB).Scan(&n)
	if n != 0 {
		t.Fatalf("disabled list rows remain: %d", n)
	}
}

func TestFileSource(t *testing.T) {
	p := filepath.Join(t.TempDir(), "list.txt")
	os.WriteFile(p, []byte("x.example.com\n"), 0o600)
	db, _ := store.OpenGravity(filepath.Join(t.TempDir(), "g.db"))
	defer db.Close()
	AddAdlist(context.Background(), db, p, "")
	res, err := Update(context.Background(), db, nil, nil)
	if err != nil || res.Domains != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestHolderSwap(t *testing.T) {
	var h Holder
	if h.Load().Len() != 0 || h.Load().Lookup("a.example.com") != nil {
		t.Fatal("nil matcher must be empty")
	}
}

func BenchmarkLookup1M(b *testing.B) {
	ds := make([]string, 1_000_000)
	for i := range ds {
		ds[i] = fmt.Sprintf("host%d.example.com", i)
	}
	mm := buildForTest(ds)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = mm.Lookup(ds[i%len(ds)])
	}
}

func buildForTest(ds []string) *Matcher {
	m := &Matcher{seed: maphash.MakeSeed()}
	ps := make([]pair, len(ds))
	for i, d := range ds {
		ps[i] = pair{maphash.String(m.seed, d), 1}
	}
	slices.SortFunc(ps, func(a, b pair) int { return cmp.Compare(a.h, b.h) })
	for _, p := range ps {
		m.hashes = append(m.hashes, p.h)
		m.lists = append(m.lists, p.l)
	}
	return m
}

func TestAntigravityAndInfo(t *testing.T) {
	dir := t.TempDir()
	bl := filepath.Join(dir, "block.txt")
	al := filepath.Join(dir, "allow.txt")
	os.WriteFile(bl, []byte("ads.example.com\nok.example.com\n"), 0o600)
	os.WriteFile(al, []byte("ok.example.com\n"), 0o600)
	db, err := store.OpenGravity(filepath.Join(dir, "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	AddAdlist(ctx, db, bl, "")
	AddAdlistType(ctx, db, al, "", TypeAllow)
	res, err := Update(ctx, db, nil, nil)
	if err != nil || res.Domains != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	g, _ := LoadMatcher(ctx, db)
	a, _ := LoadAntigravity(ctx, db)
	if g.Len() != 2 || a.Len() != 1 || a.Lookup("ok.example.com") == nil || a.Lookup("ads.example.com") != nil {
		t.Fatalf("gravity=%d antigravity=%d", g.Len(), a.Len())
	}
	var gc, ac string
	db.QueryRow(`SELECT value FROM info WHERE property='gravity_count'`).Scan(&gc)
	db.QueryRow(`SELECT value FROM info WHERE property='antigravity_count'`).Scan(&ac)
	if gc != "2" || ac != "1" {
		t.Fatalf("info counts: %s %s", gc, ac)
	}
}

func TestUpdateListOnlyTouchesThatList(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt")
	os.WriteFile(a, []byte("a1.example.com\n"), 0o600)
	os.WriteFile(b, []byte("b1.example.com\n"), 0o600)
	db, _ := store.OpenGravity(filepath.Join(dir, "g.db"))
	defer db.Close()
	ctx := context.Background()
	ida, _ := AddAdlist(ctx, db, a, "")
	AddAdlist(ctx, db, b, "")
	if _, err := Update(ctx, db, nil, nil); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(a, []byte("a1.example.com\na2.example.com\n"), 0o600)
	os.WriteFile(b, []byte("changed.example.com\n"), 0o600)
	res, err := UpdateList(ctx, db, nil, nil, ida)
	if err != nil || res.Lists != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	var na, nb int
	db.QueryRow(`SELECT count(*) FROM gravity WHERE domain = 'a2.example.com'`).Scan(&na)
	db.QueryRow(`SELECT count(*) FROM gravity WHERE domain = 'b1.example.com'`).Scan(&nb)
	if na != 1 || nb != 1 {
		t.Fatalf("a2=%d (want 1), b1=%d (want 1: list b must be untouched)", na, nb)
	}
}
