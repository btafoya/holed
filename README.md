# holed

A Pi-hole-style DNS sinkhole written in Go, with no dnsmasq. Forwarding resolver
first; built-in recursive resolver and DNSSEC later. `gravity.db` uses a
Pi-hole-compatible table layout; everything else is a clean design.

Status: Phase 3 (server, forwarder, cache, gravity, filter engine with groups/regex/allowlists, blocking modes, CNAME inspection). SIGHUP reloads rules. Use `holed -add-list URL` then `holed -gravity`.
the project plan: DNS server/forwarder/cache (1), gravity (2), filter engine (3),
local DNS (4), query log (5), REST API (6), web UI (7), DoT/DoH (8), recursion (9).

```
go run ./cmd/holed -check
go test ./...
```
