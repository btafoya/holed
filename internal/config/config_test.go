package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestInvalid(t *testing.T) {
	cases := map[string]string{
		"unknown field": "bogus=1\n",
		"bad mode":      "[blocking]\nmode=\"x\"\n",
		"bad listen":    "[dns]\nlisten=[\"nope\"]\n",
		"no upstream":   "[dns]\nupstreams=[]\n",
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
