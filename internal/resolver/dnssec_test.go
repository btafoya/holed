package resolver

import (
	"context"
	"crypto"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type mapResolver map[string]*dns.Msg

func (m mapResolver) Resolve(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	r := new(dns.Msg)
	r.SetReply(q)
	if src, ok := m[dns.CanonicalName(q.Question[0].Name)+"|"+dns.TypeToString[q.Question[0].Qtype]]; ok {
		r.Answer = src.Copy().Answer
	}
	return r, nil
}

type zoneKey struct {
	key  *dns.DNSKEY
	priv crypto.Signer
}

func newKey(t *testing.T, zone string) zoneKey {
	t.Helper()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	return zoneKey{k, priv.(crypto.Signer)}
}

func (z zoneKey) sign(t *testing.T, zone string, rrs ...dns.RR) []dns.RR {
	t.Helper()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: rrs[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		Algorithm: z.key.Algorithm, SignerName: zone, KeyTag: z.key.KeyTag(),
		Inception: uint32(time.Now().Add(-time.Hour).Unix()), Expiration: uint32(time.Now().Add(time.Hour).Unix())}
	if err := sig.Sign(z.priv, rrs); err != nil {
		t.Fatal(err)
	}
	return append(append([]dns.RR{}, rrs...), sig)
}

func TestValidatorSecureTamperedAndAnchorMismatch(t *testing.T) {
	root, ex := newKey(t, "."), newKey(t, "example.")
	a := rr(t, "example. 300 A 192.0.2.1")
	ds := ex.key.ToDS(dns.SHA256)
	build := func(a dns.RR) mapResolver {
		return mapResolver{
			".|DNSKEY":        {Answer: root.sign(t, ".", root.key)},
			"example.|DS":     {Answer: root.sign(t, ".", ds)},
			"example.|DNSKEY": {Answer: ex.sign(t, "example.", ex.key)},
			"example.|A":      {Answer: ex.sign(t, "example.", a)},
		}
	}
	anchor := root.key.ToDS(dns.SHA256)
	q := new(dns.Msg)
	q.SetQuestion("example.", dns.TypeA)

	good := &Validator{Inner: build(a), Anchors: []*dns.DS{anchor}}
	resp, err := good.Resolve(context.Background(), q)
	if err != nil || !resp.AuthenticatedData || len(resp.Answer) != 1 {
		t.Fatalf("secure: %v err=%v", resp, err)
	}

	// Signature made over a different RRset than the one served.
	m := build(a)
	m["example.|A"].Answer[0] = rr(t, "example. 300 A 192.0.2.99")
	if _, err := (&Validator{Inner: m, Anchors: []*dns.DS{anchor}}).Resolve(context.Background(), q); err == nil {
		t.Fatal("tampered answer accepted")
	}

	// Wrong trust anchor.
	bad := root.key.ToDS(dns.SHA256)
	bad.Digest = "00" + bad.Digest[2:]
	if _, err := (&Validator{Inner: build(a), Anchors: []*dns.DS{bad}}).Resolve(context.Background(), q); err == nil {
		t.Fatal("wrong anchor accepted")
	}
}

// A DS query for a CNAME owner (not a zone cut) is answered with the signed
// CNAME, not a denial; it must not be treated as bogus (info.hillsdale.edu).
func TestValidatorDSQueryAnsweredWithCNAME(t *testing.T) {
	root, ex := newKey(t, "."), newKey(t, "example.")
	cname := ex.sign(t, "example.", rr(t, "www.example. 300 CNAME target.example."))
	m := mapResolver{
		".|DNSKEY":           {Answer: root.sign(t, ".", root.key)},
		"example.|DS":        {Answer: root.sign(t, ".", ex.key.ToDS(dns.SHA256))},
		"example.|DNSKEY":    {Answer: ex.sign(t, "example.", ex.key)},
		"www.example.|DS":    {Answer: cname},
		"www.example.|CNAME": {Answer: cname},
	}
	q := new(dns.Msg)
	q.SetQuestion("www.example.", dns.TypeCNAME)
	v := &Validator{Inner: m, Anchors: []*dns.DS{root.key.ToDS(dns.SHA256)}}
	resp, err := v.Resolve(context.Background(), q)
	if err != nil || !resp.AuthenticatedData {
		t.Fatalf("resp=%v err=%v", resp, err)
	}
}
