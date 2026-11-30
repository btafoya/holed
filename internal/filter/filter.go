// Package filter decides whether a query is blocked, based on exact and regex
// allow/deny lists and gravity blocklists. Exempt clients skip all of it.
//
// Precedence (first applicable rule wins):
//
//  1. exempt client  2. exact allow  3. regex allow  4. exact deny
//  5. regex deny  6. gravity
//
// A gravity match is overridden when an allowlist adlist (antigravity)
// also contains the domain.
package filter

import (
	"context"
	"database/sql"
	"math"
	"strings"
	"sync/atomic"
	"time"
)

// Reason says why a decision was made.
type Reason uint8

const (
	ReasonNone Reason = iota
	ReasonAllowExact
	ReasonAllowRegex
	ReasonAllowList // gravity match overridden by an allowlist adlist
	ReasonDenyExact
	ReasonDenyRegex
	ReasonGravity
	ReasonCNAME  // set by the query pipeline for blocked CNAME targets
	ReasonExempt // client is exempt from filtering
)

func (r Reason) String() string {
	return [...]string{"none", "allow-exact", "allow-regex", "allow-list",
		"deny-exact", "deny-regex", "gravity", "cname", "exempt"}[r]
}

// Decision is the result of filtering one query.
type Decision struct {
	Blocked bool
	Reason  Reason
	ID      int64 // domainlist id or adlist id that matched, if any
}

// Allowed reports whether an explicit allow rule matched or the client is
// exempt; the pipeline skips CNAME inspection for these.
func (d Decision) Allowed() bool {
	return d.Reason == ReasonAllowExact || d.Reason == ReasonAllowRegex || d.Reason == ReasonExempt
}

// Normalize lowercases a DNS name and strips the trailing dot.
func Normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// Filter holds the current rule snapshot and the blocking on/off state. A nil
// *Filter allows everything. It is safe for concurrent use.
type Filter struct {
	snap          atomic.Pointer[snapshot]
	disabledUntil atomic.Int64 // 0 = enabled; MaxInt64 = disabled; else unix-nano deadline
	now           func() time.Time
}

func (f *Filter) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

// Enabled reports whether blocking is currently active.
func (f *Filter) Enabled() bool {
	v := f.disabledUntil.Load()
	return v == 0 || f.clock().UnixNano() >= v
}

// SetEnabled turns blocking on or off indefinitely.
func (f *Filter) SetEnabled(on bool) {
	if on {
		f.disabledUntil.Store(0)
	} else {
		f.disabledUntil.Store(math.MaxInt64)
	}
}

// DisableFor turns blocking off for d, after which it resumes automatically.
func (f *Filter) DisableFor(d time.Duration) {
	f.disabledUntil.Store(f.clock().Add(d).UnixNano())
}

// Reload rebuilds the snapshot from gravity.db and swaps it in atomically.
func (f *Filter) Reload(ctx context.Context, db *sql.DB) (Stats, error) {
	s, st, err := load(ctx, db)
	if err != nil {
		return st, err
	}
	f.snap.Store(s)
	return st, nil
}

// Decide evaluates domain (any case, optional trailing dot) for client.
func (f *Filter) Decide(client Addr, domain string) Decision {
	if f == nil || !f.Enabled() {
		return Decision{}
	}
	s := f.snap.Load()
	if s == nil {
		return Decision{}
	}
	return s.decide(client, Normalize(domain), f.clock())
}
