package filter

import (
	"context"
	"database/sql"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/btafoya/holed/internal/gravity"
)

// Addr is a client address.
type Addr = netip.Addr

type regexRule struct {
	re *regexp.Regexp
	id int64
}

// clientRule is a client row: exempt clients skip filtering until expires
// (unix seconds; 0 = never). A non-exempt row still matters: it overrides a
// wider exempt prefix.
type clientRule struct {
	exempt  bool
	expires int64
}

func (c clientRule) active(now time.Time) bool {
	return c.exempt && (c.expires == 0 || now.Unix() < c.expires)
}

type clientNet struct {
	prefix netip.Prefix
	clientRule
}

// Stats describes a loaded snapshot.
type Stats struct {
	ExactAllow, ExactDeny, RegexAllow, RegexDeny int
	InvalidRegex                                 int
	Clients                                      int
	Gravity, Antigravity                         int
}

type snapshot struct {
	exactAllow, exactDeny map[string]int64
	regexAllow, regexDeny []regexRule
	gravity, anti         *gravity.Matcher
	clientAddrs           map[netip.Addr]clientRule
	clientNets            []clientNet // longest prefix first
}

// exempt reports whether c is exempt: an exact address match wins, then the
// longest matching prefix.
func (s *snapshot) exempt(c netip.Addr, now time.Time) bool {
	c = c.Unmap()
	if r, ok := s.clientAddrs[c]; ok {
		return r.active(now)
	}
	for _, n := range s.clientNets {
		if n.prefix.Contains(c) {
			return n.active(now)
		}
	}
	return false
}

func (s *snapshot) decide(client netip.Addr, d string, now time.Time) Decision {
	if s.exempt(client, now) {
		return Decision{Reason: ReasonExempt}
	}
	if id, ok := s.exactAllow[d]; ok {
		return Decision{Reason: ReasonAllowExact, ID: id}
	}
	for _, r := range s.regexAllow {
		if r.re.MatchString(d) {
			return Decision{Reason: ReasonAllowRegex, ID: r.id}
		}
	}
	if id, ok := s.exactDeny[d]; ok {
		return Decision{Blocked: true, Reason: ReasonDenyExact, ID: id}
	}
	for _, r := range s.regexDeny {
		if r.re.MatchString(d) {
			return Decision{Blocked: true, Reason: ReasonDenyRegex, ID: r.id}
		}
	}
	if ids := s.gravity.Lookup(d); len(ids) > 0 {
		if aids := s.anti.Lookup(d); len(aids) > 0 {
			return Decision{Reason: ReasonAllowList, ID: int64(aids[0])}
		}
		return Decision{Blocked: true, Reason: ReasonGravity, ID: int64(ids[0])}
	}
	return Decision{}
}

func load(ctx context.Context, db *sql.DB) (*snapshot, Stats, error) {
	var st Stats
	s := &snapshot{
		exactAllow: map[string]int64{}, exactDeny: map[string]int64{},
		clientAddrs: map[netip.Addr]clientRule{},
	}

	type dom struct {
		id     int64
		typ    int
		domain string
	}
	var doms []dom
	rows, err := db.QueryContext(ctx, `SELECT id, type, domain FROM domainlist WHERE enabled = 1 ORDER BY id`)
	if err != nil {
		return nil, st, err
	}
	for rows.Next() {
		var d dom
		if err := rows.Scan(&d.id, &d.typ, &d.domain); err != nil {
			rows.Close()
			return nil, st, err
		}
		doms = append(doms, d)
	}
	rows.Close()
	for _, d := range doms {
		switch d.typ {
		case 0:
			s.exactAllow[strings.ToLower(d.domain)] = d.id
			st.ExactAllow++
		case 1:
			s.exactDeny[strings.ToLower(d.domain)] = d.id
			st.ExactDeny++
		case 2, 3:
			re, err := regexp.Compile("(?i)" + d.domain)
			if err != nil {
				st.InvalidRegex++
				continue
			}
			if d.typ == 2 {
				s.regexAllow = append(s.regexAllow, regexRule{re, d.id})
				st.RegexAllow++
			} else {
				s.regexDeny = append(s.regexDeny, regexRule{re, d.id})
				st.RegexDeny++
			}
		}
	}

	rows, err = db.QueryContext(ctx, `SELECT ip, enabled, COALESCE(expires, 0) FROM client`)
	if err != nil {
		return nil, st, err
	}
	for rows.Next() {
		var ip string
		var r clientRule
		if err := rows.Scan(&ip, &r.exempt, &r.expires); err != nil {
			rows.Close()
			return nil, st, err
		}
		if p, err := netip.ParsePrefix(ip); err == nil {
			s.clientNets = append(s.clientNets, clientNet{p.Masked(), r})
		} else if a, err := netip.ParseAddr(ip); err == nil {
			s.clientAddrs[a.Unmap()] = r
		} else {
			continue // MAC, hostname and interface identifiers are not supported yet
		}
		st.Clients++
	}
	rows.Close()
	sort.SliceStable(s.clientNets, func(i, j int) bool {
		return s.clientNets[i].prefix.Bits() > s.clientNets[j].prefix.Bits()
	})

	if s.gravity, err = gravity.LoadMatcher(ctx, db); err != nil {
		return nil, st, err
	}
	if s.anti, err = gravity.LoadAntigravity(ctx, db); err != nil {
		return nil, st, err
	}
	st.Gravity, st.Antigravity = s.gravity.Len(), s.anti.Len()
	return s, st, nil
}
