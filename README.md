# holed

A Pi-hole-style DNS sinkhole written in Go, with no dnsmasq. `gravity.db` uses a
Pi-hole-compatible table layout; everything else is a clean design.

Features: UDP/TCP DNS, cache, forwarding or built-in iterative recursion
(`dns.mode = forward|recursive|hybrid`), optional DNSSEC validation
(`dns.dnssec = true`), gravity blocklists + allow/deny/regex rules + groups,
local DNS records / hosts files / conditional forwarding, async query log,
REST API + embedded web UI, DoT and DoH listeners.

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
mode = "forward"        # forward | recursive | hybrid
upstreams = ["1.1.1.1:53", "9.9.9.9:53"]
dnssec = false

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

`GET /api/stats?window=24h`, `GET /api/queries?domain=&client=&status=&before=&limit=`,
`GET|POST /api/blocking` (`{"enabled":false,"seconds":300}`), `GET|POST /api/gravity`,
and `GET|POST /api/{adlists,domains,records,conditional}` with
`PATCH|DELETE /api/<name>/{id}`. Writes must be `application/json`.

`/api/groups`, `/api/clients` and `PUT /api/{adlists,domains,clients}/{id}/groups` (`{"groups":[0,1]}`) manage groups.
Sample config and systemd unit: `packaging/`. SIGHUP also reloads the TLS certificate.

Not implemented:
IPv6 root hints, per-client DNSSEC policy, reload of upstreams/listeners without restart.
