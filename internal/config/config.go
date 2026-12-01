// Package config loads and validates holed's TOML configuration.
package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
	toml "github.com/pelletier/go-toml/v2"
)

// Config is the root configuration.
type Config struct {
	Log      Log      `toml:"log"`
	DNS      DNS      `toml:"dns"`
	Blocking Blocking `toml:"blocking"`
	Storage  Storage  `toml:"storage"`
	API      API      `toml:"api"`
	TLS      TLS      `toml:"tls"`
}

type Log struct {
	Level  string `toml:"level"`  // debug|info|warn|error
	Format string `toml:"format"` // text|json
}

type DNS struct {
	Listen []string `toml:"listen"` // host:port, UDP+TCP
	// Upstreams are used by mode "forward", and as the fallback of "hybrid".
	// They are ignored in mode "recursive" (the default).
	Upstreams []string `toml:"upstreams"` // host:port (plain) for now
	Mode      string   `toml:"mode"`      // recursive (default)|hybrid|forward
	// HostsFiles are /etc/hosts-style files served as local records.
	HostsFiles []string `toml:"hosts_files"`
	// BogusPriv answers reverse lookups for private ranges with NXDOMAIN
	// instead of forwarding them upstream (unless a conditional forward or
	// local record applies).
	BogusPriv bool `toml:"bogus_priv"`
	// DNSSEC validates answers (AD bit set when secure, SERVFAIL when bogus).
	// On by default. With mode "forward" the upstreams must be DNSSEC-aware.
	DNSSEC bool `toml:"dnssec"`
	// DNSSECSkip lists negative trust anchors: names at or below these skip
	// validation. More can be added at runtime (with an expiry) via the API.
	DNSSECSkip []string `toml:"dnssec_skip"`
	// RecursiveIPv6 lets the recursive resolver contact name servers over IPv6.
	RecursiveIPv6 bool `toml:"recursive_ipv6"`
	// AllowNets restricts which clients may query (CIDRs or addresses); others
	// get REFUSED. Empty allows everyone: set it on any internet-reachable host.
	AllowNets []string `toml:"allow_nets"`
	Cache     Cache    `toml:"cache"`
}

type Cache struct {
	Size   int      `toml:"size"`
	MinTTL Duration `toml:"min_ttl"`
	MaxTTL Duration `toml:"max_ttl"`
	// StaleWindow is how long an expired answer may still be served when
	// resolution fails (RFC 8767). 0 disables serve-stale.
	StaleWindow Duration `toml:"stale_window"`
}

type Blocking struct {
	Enabled bool   `toml:"enabled"`
	Mode    string `toml:"mode"` // null|nxdomain|nodata|ip|refused
	IPv4    string `toml:"ipv4"`
	IPv6    string `toml:"ipv6"`
}

type Storage struct {
	GravityDB string `toml:"gravity_db"`
	QueriesDB string `toml:"queries_db"`
	// CacheDB persists resolver caches across restarts. Disposable; empty disables.
	CacheDB   string   `toml:"cache_db"`
	Retention Duration `toml:"retention"`
}

type API struct {
	Listen string `toml:"listen"`
	// Token, if set, is required as "Authorization: Bearer <token>" on /api.
	Token string `toml:"token"`
	DoH   bool   `toml:"doh"` // also serve the UI/API on the tls.doh listener (HTTPS, same certificate); token required
}

// TLS configures the encrypted DNS listeners. DoT and DoH are host:port
// addresses; leave empty to disable. Cert and Key are required if either is set.
type TLS struct {
	Cert string `toml:"cert"`
	Key  string `toml:"key"`
	DoT  string `toml:"dot"` // DNS over TLS, e.g. ":853"
	DoH  string `toml:"doh"` // DNS over HTTPS at /dns-query, e.g. ":443"
	ACME ACME   `toml:"acme"`
}

// ACME obtains and renews a Let's Encrypt certificate (DNS-01 via Cloudflare)
// when Domains is set; Cert and Key are then not needed.
type ACME struct {
	Domains   []string `toml:"domains"`
	Email     string   `toml:"email"`
	Token     string   `toml:"token"`     // Cloudflare API token: Zone:Read + DNS:Edit
	Dir       string   `toml:"dir"`       // account key and certificate; default "acme"
	Staging   bool     `toml:"staging"`   // Let's Encrypt staging CA
	Resolvers []string `toml:"resolvers"` // for the ACME zone lookup; must not be holed itself
}

// Default returns the built-in defaults.
func Default() Config {
	return Config{
		Log: Log{Level: "info", Format: "text"},
		DNS: DNS{
			Listen:    []string{":53"},
			Mode:      "recursive",
			DNSSEC:    true,
			BogusPriv: true,
			Cache:     Cache{Size: 10000, MinTTL: 0, MaxTTL: Duration(24 * time.Hour), StaleWindow: Duration(24 * time.Hour)},
		},
		Blocking: Blocking{Enabled: true, Mode: "null", IPv4: "0.0.0.0", IPv6: "::"},
		Storage: Storage{
			GravityDB: "gravity.db",
			QueriesDB: "queries.db",
			CacheDB:   "cache.db",
			Retention: Duration(91 * 24 * time.Hour),
		},
		API: API{Listen: "127.0.0.1:8080"},
		TLS: TLS{ACME: ACME{Dir: "acme", Resolvers: []string{"1.1.1.1:53", "9.9.9.9:53"}}},
	}
}

// Load reads path (TOML) over the defaults and validates the result.
// An empty path returns validated defaults.
func Load(path string) (Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return c, fmt.Errorf("read config: %w", err)
		}
		dec := toml.NewDecoder(strings.NewReader(string(b)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return c, fmt.Errorf("parse config: %w", err)
		}
	}
	return c, c.Validate()
}

// Validate checks the configuration for errors.
func (c Config) Validate() error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("log.level %q invalid", c.Log.Level)
	}
	switch c.Log.Format {
	case "text", "json":
	default:
		add("log.format %q invalid", c.Log.Format)
	}
	if len(c.DNS.Listen) == 0 {
		add("dns.listen must not be empty")
	}
	for _, l := range c.DNS.Listen {
		if _, _, err := net.SplitHostPort(l); err != nil {
			add("dns.listen %q: %v", l, err)
		}
	}
	switch c.DNS.Mode {
	case "forward", "recursive", "hybrid":
	default:
		add("dns.mode %q invalid", c.DNS.Mode)
	}
	if c.DNS.Mode != "recursive" && len(c.DNS.Upstreams) == 0 {
		add("dns.upstreams required when dns.mode is %q", c.DNS.Mode)
	}
	for _, u := range c.DNS.Upstreams {
		if _, _, err := net.SplitHostPort(u); err != nil {
			add("dns.upstreams %q: %v", u, err)
		}
	}
	for _, d := range c.DNS.DNSSECSkip {
		if _, ok := dns.IsDomainName(d); !ok || strings.ContainsAny(d, " \t/") {
			add("dns.dnssec_skip %q is not a domain name", d)
		}
	}
	if c.DNS.Cache.StaleWindow < 0 {
		add("dns.cache.stale_window must be >= 0")
	}
	if c.DNS.Cache.Size < 0 {
		add("dns.cache.size must be >= 0")
	}
	if c.DNS.Cache.MaxTTL < c.DNS.Cache.MinTTL {
		add("dns.cache.max_ttl must be >= min_ttl")
	}
	switch c.Blocking.Mode {
	case "null", "nxdomain", "nodata", "refused":
	case "ip":
		if net.ParseIP(c.Blocking.IPv4) == nil && net.ParseIP(c.Blocking.IPv6) == nil {
			add("blocking.mode ip requires a valid ipv4 or ipv6")
		}
	default:
		add("blocking.mode %q invalid", c.Blocking.Mode)
	}
	if c.Storage.GravityDB == "" || c.Storage.QueriesDB == "" {
		add("storage paths must not be empty")
	}
	for _, n := range c.DNS.AllowNets {
		if _, err := ParseNet(n); err != nil {
			add("dns.allow_nets %q: not an address or CIDR", n)
		}
	}
	if c.API.Listen != "" {
		if host, _, err := net.SplitHostPort(c.API.Listen); err != nil {
			add("api.listen %q: %v", c.API.Listen, err)
		} else if c.API.Token == "" && !loopbackHost(host) {
			add("api.token required when api.listen %q is not loopback", c.API.Listen)
		}
	}
	if c.API.DoH {
		if c.TLS.DoH == "" {
			add("api.doh requires tls.doh")
		}
		if c.API.Token == "" {
			add("api.token required when api.doh serves the UI on the network")
		}
	}
	for _, l := range []string{c.TLS.DoT, c.TLS.DoH} {
		if l == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(l); err != nil {
			add("tls listen %q: %v", l, err)
		}
		if len(c.TLS.ACME.Domains) == 0 && (c.TLS.Cert == "" || c.TLS.Key == "") {
			add("tls.cert and tls.key (or tls.acme.domains) required for dot/doh")
		}
	}
	if len(c.TLS.ACME.Domains) > 0 && c.TLS.ACME.Token == "" {
		add("tls.acme.token required with tls.acme.domains")
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid config: %s", strings.Join(errs, "; "))
	}
	return nil
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

// ParseNet parses a CIDR or a single address (as a host prefix).
func ParseNet(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// NewLogger builds a slog.Logger from the log settings.
func (c Config) NewLogger() *slog.Logger {
	var lvl slog.Level
	_ = lvl.UnmarshalText([]byte(c.Log.Level))
	opts := &slog.HandlerOptions{Level: lvl}
	if c.Log.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

// Duration is a time.Duration that TOML can set from a string such as "24h".
type Duration time.Duration

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = Duration(v)
	return err
}
