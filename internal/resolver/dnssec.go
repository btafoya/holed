package resolver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/persist"
)

// RootAnchors are the IANA root zone trust anchors (KSK-2017 and KSK-2024).
var RootAnchors = []*dns.DS{
	{KeyTag: 20326, Algorithm: 8, DigestType: 2, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{KeyTag: 38696, Algorithm: 8, DigestType: 2, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

var errInsecure = errors.New("zone is insecure")

// ErrBogus marks a validation failure (as opposed to an upstream failure).
var ErrBogus = errors.New("dnssec bogus")

// errUpstream marks failures to fetch data, which are not validation failures.
var errUpstream = errors.New("upstream failure")

// Validator performs DNSSEC validation on answers from Inner. Secure answers
// get the AD bit; bogus answers return an error (SERVFAIL); answers from
// unsigned zones pass through unvalidated. Queries with CD set skip validation.
type Validator struct {
	Inner   Resolver
	Anchors []*dns.DS // default RootAnchors
	NTA     *NTA      // names below these skip validation
	Now     func() time.Time

	mu   sync.Mutex
	keys map[string]keyEntry
	ds   map[string]dsEntry
}

type keyEntry struct {
	keys []*dns.DNSKEY
	exp  time.Time
}

type dsEntry struct {
	ds    []*dns.DS
	isCut bool // meaningful when len(ds)==0: delegation without DS (insecure)
	exp   time.Time
}

func (v *Validator) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Validator) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if len(q.Question) != 1 || q.CheckingDisabled {
		return v.Inner.Resolve(ctx, q)
	}
	clientDO := false
	if o := q.IsEdns0(); o != nil {
		clientDO = o.Do()
	}
	ctx = withBudget(ctx)
	q2 := q.Copy()
	if o := q2.IsEdns0(); o != nil {
		o.SetDo()
	} else {
		q2.SetEdns0(1232, true)
	}
	resp, err := v.inner(ctx, q2)
	if err != nil {
		return nil, err
	}
	sec, err := v.validate(ctx, resp, q.Question[0])
	if err != nil {
		if errors.Is(err, errUpstream) {
			return nil, err
		}
		return nil, fmt.Errorf("dnssec: %s: %w: %w", q.Question[0].Name, ErrBogus, err)
	}
	resp.AuthenticatedData = sec
	if !clientDO {
		StripDNSSEC(resp)
	}
	return resp, nil
}

// inner resolves q through Inner, tagging failures as upstream failures.
func (v *Validator) inner(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	m, err := v.Inner.Resolve(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUpstream, err)
	}
	return m, nil
}

func labels(n string) int { return dns.CountLabel(dns.CanonicalName(n)) }

func parentOf(n string) string {
	n = dns.CanonicalName(n)
	if n == "." {
		return "."
	}
	if p := n[strings.IndexByte(n, '.')+1:]; p != "" {
		return p
	}
	return "."
}

// rrsets groups rrs (excluding RRSIG) by owner+type, with covering RRSIGs.
type rrset struct {
	rrs  []dns.RR
	sigs []*dns.RRSIG
}

func group(rrs []dns.RR) []*rrset {
	idx := map[string]*rrset{}
	var order []*rrset
	key := func(n string, t uint16) string { return dns.CanonicalName(n) + "|" + dns.TypeToString[t] }
	for _, rr := range rrs {
		if _, ok := rr.(*dns.RRSIG); ok || rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		k := key(rr.Header().Name, rr.Header().Rrtype)
		s := idx[k]
		if s == nil {
			s = &rrset{}
			idx[k] = s
			order = append(order, s)
		}
		s.rrs = append(s.rrs, rr)
	}
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); ok {
			if s := idx[key(sig.Hdr.Name, sig.TypeCovered)]; s != nil {
				s.sigs = append(s.sigs, sig)
			}
		}
	}
	return order
}

// verify checks one rrset against the keys of its signers.
func (v *Validator) verify(ctx context.Context, s *rrset) error {
	if len(s.sigs) == 0 {
		return errors.New("missing RRSIG")
	}
	var last error
	for _, sig := range s.sigs {
		if !sig.ValidityPeriod(v.now()) {
			last = errors.New("signature expired or not yet valid")
			continue
		}
		keys, err := v.zoneKeys(ctx, sig.SignerName)
		if err != nil {
			if errors.Is(err, errInsecure) {
				return err
			}
			last = err
			continue
		}
		for _, k := range keys {
			if k.KeyTag() == sig.KeyTag && k.Algorithm == sig.Algorithm {
				if last = sig.Verify(k, s.rrs); last == nil {
					return nil
				}
			}
		}
		if last == nil {
			last = errors.New("no matching DNSKEY")
		}
	}
	return last
}

// zoneInsecure reports whether name lies below an unsigned delegation, walking
// the chain of trust from the root. It returns the validation error for a
// broken chain.
func (v *Validator) zoneInsecure(ctx context.Context, name string) (bool, error) {
	name = dns.CanonicalName(name)
	if v.NTA.Match(name) {
		return true, nil
	}
	parts := dns.SplitDomainName(name)
	for i := len(parts) - 1; i >= 0; i-- {
		n := dns.Fqdn(strings.Join(parts[i:], "."))
		e, err := v.dsFor(ctx, n)
		if err != nil {
			return false, err
		}
		if len(e.ds) == 0 && e.isCut {
			return true, nil
		}
	}
	return false, nil
}

func (v *Validator) validate(ctx context.Context, resp *dns.Msg, q dns.Question) (bool, error) {
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return false, nil
	}
	anyInsecure := false
	sets := group(resp.Answer)
	for _, s := range sets {
		owner := s.rrs[0].Header().Name
		insecure, err := v.zoneInsecure(ctx, owner)
		if err != nil {
			return false, err
		}
		if insecure {
			anyInsecure = true
			continue
		}
		if err := v.verify(ctx, s); err != nil {
			return false, fmt.Errorf("%s %s: %w", owner, dns.TypeToString[s.rrs[0].Header().Rrtype], err)
		}
		for _, sig := range s.sigs { // wildcard expansion needs a proof the name does not exist
			if int(sig.Labels) < labels(owner) {
				if err := v.denyName(ctx, resp.Ns, owner, q.Qtype, modeWildcard); err != nil {
					return false, err
				}
				break
			}
		}
	}
	if len(sets) > 0 {
		return !anyInsecure, nil
	}
	// NODATA / NXDOMAIN: the authority section must prove it.
	name := q.Name
	insecure, err := v.zoneInsecure(ctx, name)
	if err != nil {
		return false, err
	}
	if insecure {
		return false, nil
	}
	mode := modeNoData
	if resp.Rcode == dns.RcodeNameError {
		mode = modeNXDomain
	}
	if err := v.denyName(ctx, resp.Ns, name, q.Qtype, mode); err != nil {
		return false, err
	}
	return true, nil
}

// zoneKeys returns the validated DNSKEYs of zone, or errInsecure.
func (v *Validator) zoneKeys(ctx context.Context, zone string) ([]*dns.DNSKEY, error) {
	zone = dns.CanonicalName(zone)
	v.mu.Lock()
	if e, ok := v.keys[zone]; ok && v.now().Before(e.exp) {
		v.mu.Unlock()
		return e.keys, nil
	}
	v.mu.Unlock()

	var anchors []*dns.DS
	if zone == "." {
		anchors = v.Anchors
		if anchors == nil {
			anchors = RootAnchors
		}
	} else {
		e, err := v.dsFor(ctx, zone)
		if err != nil {
			return nil, err
		}
		if len(e.ds) == 0 {
			return nil, errInsecure
		}
		anchors = e.ds
	}

	q := new(dns.Msg)
	q.SetQuestion(zone, dns.TypeDNSKEY)
	q.SetEdns0(1232, true)
	resp, err := v.inner(ctx, q)
	if err != nil {
		return nil, err
	}
	var set *rrset
	for _, s := range group(resp.Answer) {
		if s.rrs[0].Header().Rrtype == dns.TypeDNSKEY && dns.CanonicalName(s.rrs[0].Header().Name) == zone {
			set = s
		}
	}
	if set == nil {
		return nil, fmt.Errorf("no DNSKEY for %s", zone)
	}
	var keys []*dns.DNSKEY
	for _, rr := range set.rrs {
		keys = append(keys, rr.(*dns.DNSKEY))
	}
	trusted := false
	for _, k := range keys {
		if k.Flags&dns.ZONE == 0 || !matchesDS(k, anchors) {
			continue
		}
		for _, sig := range set.sigs {
			if sig.KeyTag == k.KeyTag() && sig.ValidityPeriod(v.now()) && sig.Verify(k, set.rrs) == nil {
				trusted = true
			}
		}
	}
	if !trusted {
		return nil, fmt.Errorf("DNSKEY set of %s does not match DS/anchor", zone)
	}
	ttl := time.Duration(min(set.rrs[0].Header().Ttl, 3600)) * time.Second
	v.mu.Lock()
	if v.keys == nil {
		v.keys = map[string]keyEntry{}
	}
	v.keys[zone] = keyEntry{keys, v.now().Add(ttl)}
	v.mu.Unlock()
	return keys, nil
}

func matchesDS(k *dns.DNSKEY, dss []*dns.DS) bool {
	for _, d := range dss {
		if d.KeyTag != k.KeyTag() || d.Algorithm != k.Algorithm {
			continue
		}
		if c := k.ToDS(d.DigestType); c != nil && strings.EqualFold(c.Digest, d.Digest) {
			return true
		}
	}
	return false
}

// dsFor returns the validated DS state of name: DS records (a signed zone),
// none with isCut (an insecure delegation), or none and !isCut (not a zone
// cut at all). The root has no DS and counts as signed.
func (v *Validator) dsFor(ctx context.Context, name string) (dsEntry, error) {
	name = dns.CanonicalName(name)
	if name == "." {
		return dsEntry{ds: []*dns.DS{{}}}, nil // marker: signed, anchored separately
	}
	v.mu.Lock()
	if e, ok := v.ds[name]; ok && v.now().Before(e.exp) {
		v.mu.Unlock()
		return e, nil
	}
	v.mu.Unlock()

	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeDS)
	q.SetEdns0(1232, true)
	resp, err := v.inner(ctx, q)
	if err != nil {
		return dsEntry{}, err
	}
	e := dsEntry{exp: v.now().Add(10 * time.Minute)}
	var set, cname *rrset
	for _, s := range group(resp.Answer) {
		if dns.CanonicalName(s.rrs[0].Header().Name) != name {
			continue
		}
		switch s.rrs[0].Header().Rrtype {
		case dns.TypeDS:
			set = s
		case dns.TypeCNAME:
			cname = s
		}
	}
	switch {
	case set == nil && cname != nil:
		// A CNAME owner is never a zone cut; the parent answers with the
		// signed CNAME instead of a DS denial.
		if err := v.verify(ctx, cname); err != nil {
			if !errors.Is(err, errInsecure) {
				return dsEntry{}, fmt.Errorf("DS %s (CNAME): %w", name, err)
			}
			e.isCut = true
		}
	case set != nil:
		if err := v.verify(ctx, set); err != nil {
			if errors.Is(err, errInsecure) { // parent zone unsigned: so is this one
				e.isCut = true
				break
			}
			return dsEntry{}, fmt.Errorf("DS %s: %w", name, err)
		}
		for _, rr := range set.rrs {
			e.ds = append(e.ds, rr.(*dns.DS))
		}
	case resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError:
		if parentUnsigned, err := v.signerInsecure(ctx, resp.Ns); err != nil {
			return dsEntry{}, err
		} else if parentUnsigned {
			e.isCut = true // above an insecure point: nothing to prove
			break
		}
		mode := modeNoData
		if resp.Rcode == dns.RcodeNameError {
			mode = modeNXDomain
		}
		d, err := v.denyNameResult(ctx, resp.Ns, name, dns.TypeDS, mode)
		if err != nil {
			return dsEntry{}, fmt.Errorf("DS %s denial: %w", name, err)
		}
		e.isCut = d.cut || d.optOut
	default:
		return dsEntry{}, fmt.Errorf("DS %s: rcode %s", name, dns.RcodeToString[resp.Rcode])
	}
	v.mu.Lock()
	if v.ds == nil {
		v.ds = map[string]dsEntry{}
	}
	v.ds[name] = e
	v.mu.Unlock()
	return e, nil
}

// signerInsecure reports whether the authority section is signed by (or
// lacks signatures because of) an unsigned ancestor zone.
func (v *Validator) signerInsecure(ctx context.Context, ns []dns.RR) (bool, error) {
	for _, s := range group(ns) {
		if s.rrs[0].Header().Rrtype == dns.TypeSOA {
			insecure, err := v.zoneInsecure(ctx, s.rrs[0].Header().Name)
			return insecure, err
		}
	}
	return false, nil
}

// Sizes returns the number of cached zone key sets and DS entries.
func (v *Validator) Sizes() (keys, ds int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.keys), len(v.ds)
}

// Sources returns the validator's persistable caches, keyed by kind.
func (v *Validator) Sources() map[string]persist.Source {
	return map[string]persist.Source{"keys": keySource{v}, "ds": dsSource{v}}
}

type rrJSON struct {
	Cut bool     `json:"cut,omitempty"`
	RRs []string `json:"rrs"`
}

func parseRRs(ss []string) []dns.RR {
	var out []dns.RR
	for _, s := range ss {
		if rr, err := dns.NewRR(s); err == nil {
			out = append(out, rr)
		}
	}
	return out
}

type keySource struct{ v *Validator }

func (s keySource) Dump() []persist.Item {
	s.v.mu.Lock()
	defer s.v.mu.Unlock()
	var out []persist.Item
	for z, e := range s.v.keys {
		j := rrJSON{}
		for _, k := range e.keys {
			j.RRs = append(j.RRs, k.String())
		}
		if b, err := json.Marshal(j); err == nil && s.v.now().Before(e.exp) {
			out = append(out, persist.Item{Key: z, Val: b, Exp: e.exp})
		}
	}
	return out
}

func (s keySource) Load(items []persist.Item) {
	s.v.mu.Lock()
	defer s.v.mu.Unlock()
	if s.v.keys == nil {
		s.v.keys = map[string]keyEntry{}
	}
	for _, it := range items {
		var j rrJSON
		if json.Unmarshal(it.Val, &j) != nil {
			continue
		}
		var keys []*dns.DNSKEY
		for _, rr := range parseRRs(j.RRs) {
			if k, ok := rr.(*dns.DNSKEY); ok {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			s.v.keys[it.Key] = keyEntry{keys, it.Exp}
		}
	}
}

type dsSource struct{ v *Validator }

func (s dsSource) Dump() []persist.Item {
	s.v.mu.Lock()
	defer s.v.mu.Unlock()
	var out []persist.Item
	for n, e := range s.v.ds {
		j := rrJSON{Cut: e.isCut}
		for _, d := range e.ds {
			j.RRs = append(j.RRs, d.String())
		}
		if b, err := json.Marshal(j); err == nil && s.v.now().Before(e.exp) {
			out = append(out, persist.Item{Key: n, Val: b, Exp: e.exp})
		}
	}
	return out
}

func (s dsSource) Load(items []persist.Item) {
	s.v.mu.Lock()
	defer s.v.mu.Unlock()
	if s.v.ds == nil {
		s.v.ds = map[string]dsEntry{}
	}
	for _, it := range items {
		var j rrJSON
		if json.Unmarshal(it.Val, &j) != nil {
			continue
		}
		e := dsEntry{isCut: j.Cut, exp: it.Exp}
		for _, rr := range parseRRs(j.RRs) {
			if d, ok := rr.(*dns.DS); ok {
				e.ds = append(e.ds, d)
			}
		}
		s.v.ds[it.Key] = e
	}
}
