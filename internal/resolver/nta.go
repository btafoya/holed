package resolver

import (
	"context"
	"database/sql"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// NTA is a set of negative trust anchors: names at or below an entry skip
// DNSSEC validation until the entry expires. A nil *NTA matches nothing.
type NTA struct {
	Now func() time.Time

	mu sync.RWMutex
	m  map[string]time.Time // canonical name -> expiry (zero = never)
}

func (n *NTA) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

// Match reports whether name is covered by an unexpired entry.
func (n *NTA) Match(name string) bool {
	if n == nil {
		return false
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	if len(n.m) == 0 {
		return false
	}
	now := n.now()
	for s := dns.CanonicalName(name); ; s = parentOf(s) {
		if exp, ok := n.m[s]; ok && (exp.IsZero() || now.Before(exp)) {
			return true
		}
		if s == "." {
			return false
		}
	}
}

// Set replaces the entries and reports whether the effective set changed.
func (n *NTA) Set(entries map[string]time.Time) bool {
	m := make(map[string]time.Time, len(entries))
	for k, v := range entries {
		m[dns.CanonicalName(k)] = v
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	changed := !maps.Equal(n.m, m)
	n.m = m
	return changed
}

// Expire drops expired entries and reports whether any were dropped.
func (n *NTA) Expire() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	dropped := false
	for k, exp := range n.m {
		if !exp.IsZero() && !now.Before(exp) {
			delete(n.m, k)
			dropped = true
		}
	}
	return dropped
}

// Len returns the number of entries.
func (n *NTA) Len() int {
	if n == nil {
		return 0
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return len(n.m)
}

// Reload sets the entries from static (config, no expiry) plus the enabled,
// unexpired dnssec_skip rows in db. It reports whether the set changed.
func (n *NTA) Reload(ctx context.Context, db *sql.DB, static []string) (bool, error) {
	m := map[string]time.Time{}
	for _, s := range static {
		if s = strings.TrimSpace(s); s != "" {
			m[s] = time.Time{}
		}
	}
	rows, err := db.QueryContext(ctx, `SELECT domain, expires FROM dnssec_skip WHERE enabled = 1 AND (expires IS NULL OR expires > ?)`, n.now().Unix())
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		var exp sql.NullInt64
		if err := rows.Scan(&d, &exp); err != nil {
			return false, err
		}
		if exp.Valid {
			m[d] = time.Unix(exp.Int64, 0)
		} else {
			m[d] = time.Time{}
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return n.Set(m), nil
}
