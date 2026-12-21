# holed

A very simple DNS server that doesn't rely on other DNS providers. supports secure DNS on your network using SSL certificates provided by Let's Encypt.

Features: UDP/TCP DNS, cache, built-in iterative recursion from the root servers
(the default; `dns.mode = recursive|hybrid|forward`), DNSSEC validation (on by
default), gravity blocklists + allow/deny/regex rules + exempt devices,
local DNS records / hosts files / conditional forwarding, async query log,
REST API + embedded web UI, DoT and DoH listeners.

## Install

- **NixOS:** import `packaging/nix/module.nix`; see [docs/nixos.md](docs/nixos.md).
- **systemd:** build with `go build ./cmd/holed`, install to `/usr/local/bin/holed`, copy
  `packaging/holed.service` to `/etc/systemd/system/` and `packaging/holed.example.toml` to `/etc/holed/holed.toml`.
- **Manual:** `holed -config holed.toml` (`-check` validates the config).

## Default: recursive, no third-party resolver

Out of the box holed resolves names itself, starting at the root servers, and
validates DNSSEC. No upstream resolver sees your queries; only authoritative
servers do. A bogus answer returns SERVFAIL.

**Upgrading:** the defaults changed. Before, an empty config forwarded to
1.1.1.1/9.9.9.9 without DNSSEC. Now it is `mode = "recursive"` with
`dnssec = true`. To keep the old behaviour set `mode = "forward"`,
`upstreams = [...]` and `dnssec = false` (forwarding upstreams that strip
DNSSEC records fail validation, so leave `dnssec` on only if yours pass it
through). `upstreams` is ignored in `recursive` mode; use `mode = "hybrid"` to
fall back to them when recursion fails.

What the recursive resolver does:

- QNAME minimisation (RFC 9156, relaxed): each server only sees the labels it needs; servers that break on minimised names are retried with the full name.
- Root priming: at start and when the root NS set expires. If the roots are unreachable holed still starts, logs an error, answers local and blocked names, returns SERVFAIL for the rest and recovers by itself.
- Hardening: 0x20 case randomisation (mismatched replies rejected), in-bailiwick glue and authority data only, per-server RTT ordering with back-off, and a cap of 200 upstream queries per client query.
- Prefetch of popular entries (3+ hits, last 10% of the TTL) and serve-stale (RFC 8767, `dns.cache.stale_window`, answered with TTL 30 and logged as `stale`). Bogus answers are never served stale.
- `cache.db` (`storage.cache_db`) keeps delegations, zone keys and answers across restarts. It is disposable: delete it any time.
- Negative trust anchors: a domain that fails validation because its operator broke DNSSEC can be skipped with `dns.dnssec_skip = ["example.com"]` or, with an optional expiry in hours, from the DNSSEC page of the web UI / `POST /api/dnssec-skip`. The query log marks each answer secure, insecure, bogus or skipped.

```
go run ./cmd/holed -config holed.toml
go test ./...                       # HOLED_LIVE=1 adds live DNSSEC checks
```

CLI management: `-add-list`, `-gravity`, `-add-record name,TYPE,value[,ttl]`,
`-add-conditional match,server`. SIGHUP reloads rules and local records.

## Config (TOML, all optional)

```toml
[dns]
listen = [":53"]
mode = "recursive"      # recursive | hybrid | forward
upstreams = []          # forward mode, or the hybrid fallback
dnssec = true
dnssec_skip = []        # negative trust anchors
recursive_ipv6 = false

[dns.cache]
stale_window = "24h"    # "0s" disables serve-stale

[storage]
cache_db = "cache.db"   # "" disables persistence

[api]
listen = "127.0.0.1:8080"   # web UI at /, API at /api/*; "" disables
token = ""                  # if set: Authorization: Bearer <token> on /api

[tls]                       # DoT / DoH (DoH at /dns-query)
cert = "cert.pem"
key = "key.pem"
dot = ":853"
doh = ":443"
```

## API

`GET /api/status` (mode, root reachability, cache sizes), `GET|POST /api/dnssec-skip`
(`{"domain":"example.com","hours":24}`; omit `hours` for no expiry),
`GET /api/stats?window=24h` (includes DNSSEC outcome counts), `GET /api/queries?domain=&client=&status=&before=&limit=`,
`GET|POST /api/blocking` (`{"enabled":false,"seconds":300}`), `GET|POST /api/gravity`,
and `GET|POST /api/{adlists,domains,records,conditional}` with
`PATCH|DELETE /api/<name>/{id}`. Writes must be `application/json`.

`/api/clients` manages exempt devices: `{"ip":"192.168.1.20" or CIDR,"hours":8}` (hours omitted = never expires); PATCH `{"enabled":false}` filters the device again. A single address overrides a wider subnet.
Sample config and systemd unit: `packaging/`. SIGHUP also reloads the TLS certificate.

Not implemented:
IPv6 root hints, per-client DNSSEC policy, DoT/DoH upstreams, aggressive NSEC caching,
reload of upstreams/listeners without restart.
