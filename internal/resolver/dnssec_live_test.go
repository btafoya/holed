package resolver

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Live checks against the real DNS; run with HOLED_LIVE=1.
func TestLiveDNSSEC(t *testing.T) {
	if os.Getenv("HOLED_LIVE") == "" {
		t.Skip("set HOLED_LIVE=1")
	}
	v := &Validator{Inner: &Recursive{}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ask := func(name string, typ uint16) (*dns.Msg, error) {
		q := new(dns.Msg)
		q.SetQuestion(name, typ)
		q.RecursionDesired = true
		return v.Resolve(ctx, q)
	}
	for _, c := range []struct {
		name         string
		typ          uint16
		rcode        int
		ad, wantFail bool
	}{
		{"cloudflare.com.", dns.TypeA, 0, true, false},
		{"nonexistent-holed-test.cloudflare.com.", dns.TypeA, 0, true, false}, // Cloudflare answers NODATA ("black lies")
		{"nonexistent-holed-test.iana.org.", dns.TypeA, dns.RcodeNameError, true, false},
		{"nonexistent-holed-test.internet.nl.", dns.TypeA, 0, true, false}, // wildcard-synthesized answer
		{"nonexistent-holed-test.se.", dns.TypeA, dns.RcodeNameError, true, false},
		{"cloudflare.com.", dns.TypeTXT, 0, true, false},
		{"cloudflare.com.", dns.TypeMX, 0, true, false},
		{"www.cloudflare.com.", dns.TypeAAAA, 0, true, false},
		{"iana.org.", dns.TypeA, 0, true, false}, // NSEC3 zone
		{"example.com.", dns.TypeAAAA, 0, true, false},
		{"info.hillsdale.edu.", dns.TypeA, 0, true, false},           // CNAME chain; DS for a CNAME owner returns the CNAME
		{"www.vultr.com.", dns.TypeA, 0, false, false},               // unsigned zone; its servers append bogus out-of-zone CNAME data
		{"auth.proofing.statefarm.com.", dns.TypeA, 0, false, false}, // CNAME + bogus NXDOMAIN for a .statefarm target
		{"google.com.", dns.TypeA, 0, false, false},                  // unsigned
		{"dnssec-failed.org.", dns.TypeA, 0, false, true},            // deliberately broken
	} {
		m, err := ask(c.name, c.typ)
		if c.wantFail {
			if err == nil {
				t.Errorf("%s: expected bogus, got %v", c.name, m.Answer)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s %s: %v", c.name, dns.TypeToString[c.typ], err)
			continue
		}
		if m.Rcode != c.rcode || m.AuthenticatedData != c.ad {
			t.Errorf("%s %s: rcode=%d ad=%v want rcode=%d ad=%v", c.name, dns.TypeToString[c.typ], m.Rcode, m.AuthenticatedData, c.rcode, c.ad)
		}
	}
}
