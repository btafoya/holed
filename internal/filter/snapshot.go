package filter

import (
	"context"
	"database/sql"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/btafoya/holed/internal/gravity"
)

// Addr is a client address.
type Addr = netip.Addr

type groupSet []int32 // sorted, unique

func (g groupSet) intersects(o groupSet) bool {
	for _, a := range g {
		for _, b := range o {
			if a == b {
				return true
			}
		}
	}
	return false
}

type rule struct {
	id     int64
	groups groupSet
}

type regexRule struct {
	re *regexp.Regexp
	rule
}

type clientNet struct {
	prefix netip.Prefix
	groups groupSet
}

// Stats describes a loaded snapshot.
type Stats struct {
	ExactAllow, ExactDeny, RegexAllow, RegexDeny int
	InvalidRegex                                 int
	Clients                                      int
	Gravity, Antigravity                         int
}

type snapshot struct {
	exactAllow, exactDeny map[string]rule
	regexAllow, regexDeny []regexRule
	gravity, anti         *gravity.Matcher
	adlistGroups          map[uint32]groupSet
	clientAddrs           map[netip.Addr]groupSet
	clientNets            []clientNet // longest prefix first
	defaultGroups         groupSet
}

// clientGroups resolves a client to its groups: an exact address match wins,
// then the longest matching prefix, else the default group.
func (s *snapshot) clientGroups(c netip.Addr) groupSet {
	c = c.Unmap()
	if g, ok := s.clientAddrs[c]; ok {
		return g
	}
	for _, n := range s.clientNets {
		if n.prefix.Contains(c) {
			return n.groups
		}
	}
	return s.defaultGroups
}

func (s *snapshot) decide(client netip.Addr, d string) Decision {
	cg := s.clientGroups(client)
	if len(cg) == 0 {
		return Decision{}
	}
	if r, ok := s.exactAllow[d]; ok && r.groups.intersects(cg) {
		return Decision{Reason: ReasonAllowExact, ID: r.id}
	}
	for _, r := range s.regexAllow {
		if r.groups.intersects(cg) && r.re.MatchString(d) {
			return Decision{Reason: ReasonAllowRegex, ID: r.id}
		}
	}
	if r, ok := s.exactDeny[d]; ok && r.groups.intersects(cg) {
		return Decision{Blocked: true, Reason: ReasonDenyExact, ID: r.id}
	}
	for _, r := range s.regexDeny {
		if r.groups.intersects(cg) && r.re.MatchString(d) {
			return Decision{Blocked: true, Reason: ReasonDenyRegex, ID: r.id}
		}
	}
	for _, id := range s.gravity.Lookup(d) {
		if !s.adlistGroups[id].intersects(cg) {
			continue
		}
		for _, aid := range s.anti.Lookup(d) {
			if s.adlistGroups[aid].intersects(cg) {
				return Decision{Reason: ReasonAllowList, ID: int64(aid)}
			}
		}
		return Decision{Blocked: true, Reason: ReasonGravity, ID: int64(id)}
	}
	return Decision{}
}

func addGroup(m map[int64]groupSet, id int64, g sql.NullInt64, enabled map[int32]bool) {
	if _, ok := m[id]; !ok {
		m[id] = nil
	}
	if g.Valid && enabled[int32(g.Int64)] {
		gs := int32(g.Int64)
		if !slices.Contains(m[id], gs) {
			m[id] = append(m[id], gs)
			slices.Sort(m[id])
		}
	}
}

func load(ctx context.Context, db *sql.DB) (*snapshot, Stats, error) {
	var st Stats
	s := &snapshot{
		exactAllow: map[string]rule{}, exactDeny: map[string]rule{},
		adlistGroups: map[uint32]groupSet{}, clientAddrs: map[netip.Addr]groupSet{},
	}

	enabled := map[int32]bool{}
	rows, err := db.QueryContext(ctx, `SELECT id FROM "group" WHERE enabled = 1`)
	if err != nil {
		return nil, st, err
	}
	for rows.Next() {
		var id int32
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, st, err
		}
		enabled[id] = true
	}
	rows.Close()
	if enabled[0] {
		s.defaultGroups = groupSet{0}
	}

	// Domain rules.
	type dom struct {
		typ    int
		domain string
	}
	doms := map[int64]dom{}
	dgroups := map[int64]groupSet{}
	rows, err = db.QueryContext(ctx, `
		SELECT d.id, d.type, d.domain, g.group_id
		FROM domainlist d LEFT JOIN domainlist_by_group g ON g.domainlist_id = d.id
		WHERE d.enabled = 1`)
	if err != nil {
		return nil, st, err
	}
	for rows.Next() {
		var id int64
		var typ int
		var domain string
		var g sql.NullInt64
		if err := rows.Scan(&id, &typ, &domain, &g); err != nil {
			rows.Close()
			return nil, st, err
		}
		doms[id] = dom{typ, domain}
		addGroup(dgroups, id, g, enabled)
	}
	rows.Close()
	ids := make([]int64, 0, len(doms))
	for id := range doms {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		d := doms[id]
		r := rule{id: id, groups: dgroups[id]}
		switch d.typ {
		case 0:
			s.exactAllow[strings.ToLower(d.domain)] = r
			st.ExactAllow++
		case 1:
			s.exactDeny[strings.ToLower(d.domain)] = r
			st.ExactDeny++
		case 2, 3:
			re, err := regexp.Compile("(?i)" + d.domain)
			if err != nil {
				st.InvalidRegex++
				continue
			}
			if d.typ == 2 {
				s.regexAllow = append(s.regexAllow, regexRule{re, r})
				st.RegexAllow++
			} else {
				s.regexDeny = append(s.regexDeny, regexRule{re, r})
				st.RegexDeny++
			}
		}
	}

	// Clients.
	cl := map[string]groupSet{}
	rows, err = db.QueryContext(ctx, `
		SELECT c.id, c.ip, g.group_id FROM client c
		LEFT JOIN client_by_group g ON g.client_id = c.id`)
	if err != nil {
		return nil, st, err
	}
	cids := map[int64]string{}
	cgroups := map[int64]groupSet{}
	for rows.Next() {
		var id int64
		var ip string
		var g sql.NullInt64
		if err := rows.Scan(&id, &ip, &g); err != nil {
			rows.Close()
			return nil, st, err
		}
		cids[id] = ip
		addGroup(cgroups, id, g, enabled)
	}
	rows.Close()
	for id, ip := range cids {
		cl[ip] = cgroups[id]
	}
	for ip, gs := range cl {
		if p, err := netip.ParsePrefix(ip); err == nil {
			s.clientNets = append(s.clientNets, clientNet{p.Masked(), gs})
		} else if a, err := netip.ParseAddr(ip); err == nil {
			s.clientAddrs[a.Unmap()] = gs
		} else {
			continue // MAC, hostname and interface identifiers are not supported yet
		}
		st.Clients++
	}
	sort.SliceStable(s.clientNets, func(i, j int) bool {
		return s.clientNets[i].prefix.Bits() > s.clientNets[j].prefix.Bits()
	})

	// Adlist groups (shared by blocklists and allowlists).
	rows, err = db.QueryContext(ctx, `
		SELECT a.id, g.group_id FROM adlist a
		JOIN adlist_by_group g ON g.adlist_id = a.id WHERE a.enabled = 1`)
	if err != nil {
		return nil, st, err
	}
	ag := map[int64]groupSet{}
	for rows.Next() {
		var id int64
		var g sql.NullInt64
		if err := rows.Scan(&id, &g); err != nil {
			rows.Close()
			return nil, st, err
		}
		addGroup(ag, id, g, enabled)
	}
	rows.Close()
	for id, gs := range ag {
		s.adlistGroups[uint32(id)] = gs
	}

	if s.gravity, err = gravity.LoadMatcher(ctx, db); err != nil {
		return nil, st, err
	}
	if s.anti, err = gravity.LoadAntigravity(ctx, db); err != nil {
		return nil, st, err
	}
	st.Gravity, st.Antigravity = s.gravity.Len(), s.anti.Len()
	return s, st, nil
}
