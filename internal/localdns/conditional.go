package localdns

import (
	"context"
	"database/sql"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/resolver"
)

type netRule struct {
	prefix netip.Prefix
	server string
}

type ruleset struct {
	domains map[string]string // suffix -> server
	nets    []netRule         // longest prefix first
}

// Conditional is a resolver.Resolver that sends queries matching a rule to a
// specific server and everything else to Default. With BogusPriv, reverse
// lookups for private addresses that no rule covers get NXDOMAIN instead of
// leaking upstream.
type Conditional struct {
	Default   resolver.Resolver
	BogusPriv bool
	Timeout   time.Duration
	rules     atomic.Pointer[ruleset]
}

// normServer returns host:port, defaulting to port 53.
func normServer(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s, true
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return net.JoinHostPort(a.String(), "53"), true
	}
	return "", false
}

// Reload loads enabled rules from conditional_forward. It returns the number
// of rules loaded and the number skipped as invalid.
func (c *Conditional) Reload(ctx context.Context, db *sql.DB) (loaded, invalid int, err error) {
	rs := &ruleset{domains: map[string]string{}}
	rows, err := db.QueryContext(ctx, `SELECT match, server FROM conditional_forward WHERE enabled = 1`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var match, server string
		if err := rows.Scan(&match, &server); err != nil {
			return 0, 0, err
		}
		srv, ok := normServer(server)
		if !ok {
			invalid++
			continue
		}
		match = strings.TrimSpace(match)
		if p, err := netip.ParsePrefix(match); err == nil {
			rs.nets = append(rs.nets, netRule{p.Masked(), srv})
		} else if a, err := netip.ParseAddr(match); err == nil {
			rs.nets = append(rs.nets, netRule{netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), srv})
		} else if d := Normalize(match); validName(d) {
			rs.domains[d] = srv
		} else {
			invalid++
			continue
		}
		loaded++
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	sort.SliceStable(rs.nets, func(i, j int) bool { return rs.nets[i].prefix.Bits() > rs.nets[j].prefix.Bits() })
	c.rules.Store(rs)
	return loaded, invalid, nil
}

// AddConditional inserts a rule into conditional_forward.
func AddConditional(ctx context.Context, db *sql.DB, match, server string) error {
	if _, ok := normServer(server); !ok {
		return &net.AddrError{Err: "invalid server", Addr: server}
	}
	_, err := db.ExecContext(ctx, `INSERT INTO conditional_forward(match, server) VALUES (?, ?)`, match, server)
	return err
}

func (rs *ruleset) match(name string) (string, bool) {
	if rs == nil {
		return "", false
	}
	if a, ok := ParseReverse(name); ok {
		for _, n := range rs.nets {
			if n.prefix.Contains(a) {
				return n.server, true
			}
		}
	}
	for n := name; n != ""; {
		if s, ok := rs.domains[n]; ok {
			return s, true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	return "", false
}

func (c *Conditional) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if len(q.Question) == 1 {
		name := Normalize(q.Question[0].Name)
		if srv, ok := c.rules.Load().match(name); ok {
			return (&resolver.Forwarder{Upstreams: []string{srv}, Timeout: c.Timeout}).Resolve(ctx, q)
		}
		if c.BogusPriv && q.Question[0].Qtype == dns.TypePTR {
			if a, ok := ParseReverse(name); ok && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()) {
				m := new(dns.Msg)
				m.SetRcode(q, dns.RcodeNameError)
				return m, nil
			}
		}
	}
	return c.Default.Resolve(ctx, q)
}
