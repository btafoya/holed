package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultsValid(t *testing.T) {
	if _, err := Load(""); err != nil {
		t.Fatal(err)
	}
}

func TestLoadOverrides(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte("[dns]\nlisten=[\":5353\"]\nupstreams=[\"8.8.8.8:53\"]\n[blocking]\nmode=\"nxdomain\"\n"), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS.Listen[0] != ":5353" || c.Blocking.Mode != "nxdomain" || !c.Blocking.Enabled {
		t.Fatalf("unexpected: %+v", c)
	}
}

func TestAPIBindAndAllowNets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	body := "[dns]\nallow_nets=[\"10.0.0.0/8\",\"::1\"]\n[api]\nlisten=\":8080\"\ntoken=\"s\"\n"
	os.WriteFile(p, []byte(body), 0o600)
	if _, err := Load(p); err != nil {
		t.Fatalf("non-loopback with token: %v", err)
	}
	os.WriteFile(p, []byte("[api]\nlisten=\"localhost:8080\"\n"), 0o600)
	if _, err := Load(p); err != nil {
		t.Fatalf("localhost without token: %v", err)
	}
}

func TestACMEConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte("[tls]\ndot=\":853\"\ndoh=\":443\"\n[tls.acme]\ndomains=[\"dns.example.com\"]\ntoken=\"t\"\n"), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS.ACME.Dir != "acme" || len(c.TLS.ACME.Resolvers) == 0 {
		t.Fatalf("acme defaults lost: %+v", c.TLS.ACME)
	}
}

func TestInvalid(t *testing.T) {
	cases := map[string]string{
		"unknown field":    "bogus=1\n",
		"bad mode":         "[blocking]\nmode=\"x\"\n",
		"bad listen":       "[dns]\nlisten=[\"nope\"]\n",
		"no upstream":      "[dns]\nmode=\"forward\"\nupstreams=[]\n",
		"hybrid no ups":    "[dns]\nmode=\"hybrid\"\n",
		"bad skip":         "[dns]\ndnssec_skip=[\"not a domain\"]\n",
		"bad allow":        "[dns]\nallow_nets=[\"nope\"]\n",
		"open api":         "[api]\nlisten=\":8080\"\n",
		"lan api":          "[api]\nlisten=\"192.168.1.2:8080\"\n",
		"acme no token":    "[tls]\ndot=\":853\"\n[tls.acme]\ndomains=[\"dns.example.com\"]\n",
		"api doh no doh":   "[api]\ndoh=true\ntoken=\"t\"\n",
		"api doh no token": "[tls]\ndoh=\":443\"\ncert=\"c\"\nkey=\"k\"\n[api]\ndoh=true\n",
		"dot no cert":      "[tls]\ndot=\":853\"\n",
	}
	for name, body := range cases {
		p := filepath.Join(t.TempDir(), "c.toml")
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected error", name)
		} else if !strings.Contains(err.Error(), "config") {
			t.Errorf("%s: odd error %v", name, err)
		}
	}
}

func TestExampleConfigParses(t *testing.T) {
	c, err := Load("../../packaging/holed.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(c.Storage.Retention) != 91*24*time.Hour || time.Duration(c.DNS.Cache.MaxTTL) != 24*time.Hour {
		t.Fatalf("durations not parsed: %+v", c)
	}
}

func TestDefaultsAreRecursiveWithDNSSEC(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS.Mode != "recursive" || !c.DNS.DNSSEC || len(c.DNS.Upstreams) != 0 {
		t.Fatalf("defaults: mode=%q dnssec=%v upstreams=%v", c.DNS.Mode, c.DNS.DNSSEC, c.DNS.Upstreams)
	}
	if c.DNS.Cache.StaleWindow == 0 || c.Storage.CacheDB == "" {
		t.Fatalf("stale/cache db defaults missing: %+v", c)
	}
}
