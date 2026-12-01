package acme

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestNeedsRenewal(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cert := func(days int, names ...string) *x509.Certificate {
		return &x509.Certificate{DNSNames: names, NotAfter: now.AddDate(0, 0, days)}
	}
	cases := []struct {
		name string
		c    *x509.Certificate
		want bool
	}{
		{"missing", nil, true},
		{"fresh", cert(60, "dns.example.com"), false},
		{"inside window", cert(29, "dns.example.com"), true},
		{"expired", cert(-1, "dns.example.com"), true},
		{"wrong name", cert(60, "other.example.com"), true},
	}
	for _, tc := range cases {
		if got := needsRenewal(tc.c, []string{"dns.example.com"}, now); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
