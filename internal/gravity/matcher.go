package gravity

import (
	"context"
	"database/sql"
	"hash/maphash"
	"slices"
	"sort"
	"sync/atomic"
)

// Matcher is an immutable, compact exact-match index over gravity. Each entry
// costs 12 bytes (a 64-bit domain hash plus the adlist id). A 64-bit hash
// makes a false positive across millions of entries vanishingly unlikely
// (about n^2/2^65), which is acceptable for a blocklist.
type Matcher struct {
	seed   maphash.Seed
	hashes []uint64 // sorted
	lists  []uint32 // adlist id for hashes[i]
}

type pair struct {
	h uint64
	l uint32
}

// LoadMatcher builds a Matcher from enabled adlists in gravity.db.
func LoadMatcher(ctx context.Context, db *sql.DB) (*Matcher, error) {
	return loadMatcher(ctx, db, "gravity")
}

// LoadAntigravity builds a Matcher from enabled allowlist adlists. A domain
// present here must not be blocked by a gravity match.
func LoadAntigravity(ctx context.Context, db *sql.DB) (*Matcher, error) {
	return loadMatcher(ctx, db, "antigravity")
}

func loadMatcher(ctx context.Context, db *sql.DB, table string) (*Matcher, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT g.domain, g.adlist_id FROM `+table+` g JOIN adlist a ON a.id = g.adlist_id WHERE a.enabled = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := &Matcher{seed: maphash.MakeSeed()}
	var ps []pair
	for rows.Next() {
		var d string
		var id uint32
		if err := rows.Scan(&d, &id); err != nil {
			return nil, err
		}
		ps = append(ps, pair{maphash.String(m.seed, d), id})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(ps, func(a, b pair) int {
		switch {
		case a.h < b.h:
			return -1
		case a.h > b.h:
			return 1
		}
		return int(a.l) - int(b.l)
	})
	m.hashes = make([]uint64, len(ps))
	m.lists = make([]uint32, len(ps))
	for i, p := range ps {
		m.hashes[i], m.lists[i] = p.h, p.l
	}
	return m, nil
}

// Len is the number of (domain, adlist) entries.
func (m *Matcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.hashes)
}

// Lookup returns the ids of the adlists containing domain, which must be
// lowercase with no trailing dot. It returns nil if there is no match.
func (m *Matcher) Lookup(domain string) []uint32 {
	if m == nil || len(m.hashes) == 0 {
		return nil
	}
	h := maphash.String(m.seed, domain)
	i := sort.Search(len(m.hashes), func(i int) bool { return m.hashes[i] >= h })
	j := i
	for j < len(m.hashes) && m.hashes[j] == h {
		j++
	}
	if i == j {
		return nil
	}
	return m.lists[i:j:j]
}

// Holder atomically publishes the current Matcher so gravity updates swap in
// without interrupting queries.
type Holder struct{ p atomic.Pointer[Matcher] }

func (h *Holder) Load() *Matcher   { return h.p.Load() }
func (h *Holder) Store(m *Matcher) { h.p.Store(m) }

// Reload rebuilds the matcher from db and swaps it in.
func (h *Holder) Reload(ctx context.Context, db *sql.DB) error {
	m, err := LoadMatcher(ctx, db)
	if err != nil {
		return err
	}
	h.Store(m)
	return nil
}
