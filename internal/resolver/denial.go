package resolver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

type denyMode int

const (
	modeNoData   denyMode = iota // name exists, type does not
	modeNXDomain                 // name does not exist
	modeWildcard                 // positive answer synthesized from a wildcard: name must not exist
)

type denial struct {
	exists bool // name matched an NSEC/NSEC3 (NODATA)
	cut    bool // matching record has NS without SOA: a delegation point
	optOut bool // name covered by an opt-out NSEC3 span
}

func (v *Validator) denyName(ctx context.Context, ns []dns.RR, name string, qtype uint16, mode denyMode) error {
	_, err := v.denyNameResult(ctx, ns, name, qtype, mode)
	return err
}

// denyNameResult verifies the signatures on the NSEC/NSEC3 records in ns and
// checks that they prove the absence described by mode.
func (v *Validator) denyNameResult(ctx context.Context, ns []dns.RR, name string, qtype uint16, mode denyMode) (denial, error) {
	var nsecs []*dns.NSEC
	var nsec3s []*dns.NSEC3
	for _, s := range group(ns) {
		switch s.rrs[0].(type) {
		case *dns.NSEC, *dns.NSEC3, *dns.SOA:
		default:
			continue
		}
		if err := v.verify(ctx, s); err != nil {
			return denial{}, fmt.Errorf("%s %s: %w", s.rrs[0].Header().Name, dns.TypeToString[s.rrs[0].Header().Rrtype], err)
		}
		for _, rr := range s.rrs {
			switch r := rr.(type) {
			case *dns.NSEC:
				nsecs = append(nsecs, r)
			case *dns.NSEC3:
				nsec3s = append(nsec3s, r)
			}
		}
	}
	switch {
	case len(nsec3s) > 0:
		return denyNSEC3(nsec3s, name, qtype, mode)
	case len(nsecs) > 0:
		return denyNSEC(nsecs, name, qtype, mode)
	}
	return denial{}, errors.New("no NSEC/NSEC3 proof of non-existence")
}

func hasType(bm []uint16, t uint16) bool { return slices.Contains(bm, t) }

// canonCmp orders names canonically (RFC 4034 6.1): by label, right to left.
func canonCmp(a, b string) int {
	la := dns.SplitDomainName(strings.ToLower(a))
	lb := dns.SplitDomainName(strings.ToLower(b))
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c := strings.Compare(la[i], lb[j]); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

func covers(owner, next, name string, cmp func(a, b string) int) bool {
	if cmp(owner, next) < 0 {
		return cmp(owner, name) < 0 && cmp(name, next) < 0
	}
	return cmp(owner, name) < 0 || cmp(name, next) < 0 // last record wraps to the apex
}

func denyNSEC(rs []*dns.NSEC, name string, qtype uint16, mode denyMode) (denial, error) {
	name = dns.CanonicalName(name)
	var d denial
	for _, r := range rs {
		if dns.CanonicalName(r.Hdr.Name) == name {
			if mode != modeNoData {
				return d, errors.New("NSEC matches a name claimed not to exist")
			}
			if hasType(r.TypeBitMap, qtype) || hasType(r.TypeBitMap, dns.TypeCNAME) {
				return d, errors.New("NSEC bitmap contains the queried type")
			}
			d.exists = true
			d.cut = hasType(r.TypeBitMap, dns.TypeNS) && !hasType(r.TypeBitMap, dns.TypeSOA)
			return d, nil
		}
	}
	var cover *dns.NSEC
	for _, r := range rs {
		if covers(r.Hdr.Name, r.NextDomain, name, canonCmp) {
			cover = r
			break
		}
	}
	if cover == nil {
		return d, errors.New("no NSEC covers the name")
	}
	if mode == modeWildcard {
		return d, nil
	}
	ce := commonAncestor(name, cover.Hdr.Name, cover.NextDomain)
	wild := "*." + ce
	if ce == "." {
		wild = "*."
	}
	if mode == modeNoData {
		// Covered but answered NODATA: an empty non-terminal, or a wildcard
		// that exists but lacks the type (RFC 4035 3.1.3.4).
		if dns.IsSubDomain(name, dns.CanonicalName(cover.NextDomain)) {
			return d, nil
		}
		for _, r := range rs {
			if dns.CanonicalName(r.Hdr.Name) == wild && !hasType(r.TypeBitMap, qtype) && !hasType(r.TypeBitMap, dns.TypeCNAME) {
				return d, nil
			}
		}
		return d, errors.New("NODATA but name is not in the NSEC chain")
	}
	// NXDOMAIN also needs the wildcard at the closest encloser denied.
	for _, r := range rs {
		if dns.CanonicalName(r.Hdr.Name) == wild {
			return d, errors.New("wildcard exists at closest encloser")
		}
	}
	for _, r := range rs {
		if covers(r.Hdr.Name, r.NextDomain, wild, canonCmp) {
			return d, nil
		}
	}
	return d, errors.New("wildcard not denied")
}

// commonAncestor is the longest ancestor of name shared with either neighbour.
func commonAncestor(name, a, b string) string {
	best := "."
	for _, other := range []string{a, b} {
		for n := name; ; n = parentOf(n) {
			if dns.IsSubDomain(n, dns.CanonicalName(other)) {
				if dns.CountLabel(n) > dns.CountLabel(best) {
					best = n
				}
				break
			}
			if n == "." {
				break
			}
		}
	}
	return best
}

func denyNSEC3(rs []*dns.NSEC3, name string, qtype uint16, mode denyMode) (denial, error) {
	var d denial
	p := rs[0]
	if p.Hash != dns.SHA1 || p.Iterations > 150 {
		d.optOut = true // unsupported parameters: treat the delegation as insecure (RFC 9276)
		return d, nil
	}
	name = dns.CanonicalName(name)
	match := func(n string) *dns.NSEC3 {
		for _, r := range rs {
			if r.Match(n) {
				return r
			}
		}
		return nil
	}
	cover := func(n string) *dns.NSEC3 {
		for _, r := range rs {
			if r.Cover(n) {
				return r
			}
		}
		return nil
	}
	if m := match(name); m != nil {
		if mode != modeNoData {
			return d, errors.New("NSEC3 matches a name claimed not to exist")
		}
		if hasType(m.TypeBitMap, qtype) || hasType(m.TypeBitMap, dns.TypeCNAME) {
			return d, errors.New("NSEC3 bitmap contains the queried type")
		}
		d.exists = true
		d.cut = hasType(m.TypeBitMap, dns.TypeNS) && !hasType(m.TypeBitMap, dns.TypeSOA)
		return d, nil
	}
	// Closest encloser proof (RFC 5155 8.3).
	ce, next := "", name
	for n := parentOf(name); ; n = parentOf(n) {
		if match(n) != nil {
			ce = n
			break
		}
		next = n
		if n == "." {
			return d, errors.New("no closest encloser")
		}
	}
	nc := cover(next)
	if nc == nil {
		return d, errors.New("next closer name not covered")
	}
	d.optOut = nc.Flags&1 != 0
	if mode == modeWildcard || d.optOut {
		return d, nil
	}
	wild := "*." + ce
	if ce == "." {
		wild = "*."
	}
	if mode == modeNXDomain {
		if cover(wild) == nil {
			return d, errors.New("wildcard not denied")
		}
		return d, nil
	}
	// NODATA at a name that only exists via a wildcard lacking the type.
	if m := match(wild); m == nil || hasType(m.TypeBitMap, qtype) || hasType(m.TypeBitMap, dns.TypeCNAME) {
		return d, errors.New("NODATA without a matching wildcard proof")
	}
	return d, nil
}
