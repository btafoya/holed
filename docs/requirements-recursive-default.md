# Requirements: built-in recursion as the default

Status: implemented (FR1-FR10). Acceptance 1, 2 and 4 were checked by hand against the live
internet; 3, 5 and 6 are covered by unit tests (`internal/resolver/hardening_test.go`,
`internal/server/dnssec_test.go`), 7 by `go test ./...` and `HOLED_LIVE=1`.

## Goal

holed resolves names itself, starting from the root servers, by default. No third-party
resolver sees the user's queries unless the user configures one. DNSSEC is validated by default.

## Baseline (already in the codebase)

- `dns.mode = recursive | hybrid | forward` exists; iterative walk from 13 hard-coded IPv4 root
  hints, referrals, glueless NS lookup, CNAME chasing, delegation cache (in memory).
- DNSSEC validator: chain of trust from the IANA root anchors, NSEC and NSEC3 denial, wildcard
  proofs, insecure-delegation detection, AD bit, SERVFAIL on bogus. Opt-in via `dns.dnssec`.
- Shared answer cache with singleflight; `IPv6` toggle for name-server addresses.

## Decisions taken

| Topic | Decision |
|---|---|
| Default `dns.mode` | `recursive`. Fallback to `dns.upstreams` only if the user configures `upstreams`; there is no built-in upstream list. |
| DNSSEC | On by default; bogus answers return SERVFAIL. |
| Existing installs | Default is flipped, documented in README. No migration tooling. |
| Bogus-domain escape | Negative trust anchors: config list plus API and web UI, with optional expiry. |
| Startup without root reachability | Start anyway, log a clear error, keep retrying; recursive queries SERVFAIL until reachable; health visible in the UI. |
| Persistence | Separate `cache.db` (SQLite, WAL) next to `gravity.db` and `queries.db`; safe to delete. |

## Functional requirements

**FR1. Defaults.** With no config file, holed starts in recursive mode with DNSSEC validation on.
`Default()` no longer lists `1.1.1.1`/`9.9.9.9`. `forward` and `hybrid` keep working when selected.

**FR2. Fallback.** Fallback to `dns.upstreams` happens only when `mode = "hybrid"`. In `recursive`
mode `upstreams` is ignored (logged as a warning at start if set), so no query leaks by accident.

**FR3. QNAME minimisation (RFC 9156).** Ask each server only for the labels needed to reach the
next delegation. Fall back to the full name when a server answers NXDOMAIN/errors for a minimised
name (relaxed mode), so broken authoritative servers still resolve.

**FR4. Root priming.** At start and again when the cached `. NS` set expires (follows its TTL),
query `. NS` and use the answer in place of the built-in hints. While roots are unreachable, retry with backoff. The hints remain the bootstrap. Root reachability state is exposed (log + API).

**FR5. Persistent caches.** Delegations (zone cuts and server addresses) and validated DNSKEY/DS
sets are written to `cache.db` in the background and loaded at start, honouring TTLs. The answer
cache is persisted too; expired answers are dropped at load (kept only for serve-stale, FR6), and
writes are batched in the background, never on the query path. A corrupt or missing `cache.db` is ignored.

**FR6. Prefetch and serve-stale.** Entries with at least 3 hits that are in the last 10% of their
TTL are refreshed in the background (bounded concurrency). When resolution fails, expired entries are served for a bounded
window with a short TTL (RFC 8767); stale answers are marked in the query log.

**FR7. Response hardening.**
- 0x20 case randomisation on queries to authoritative servers, mismatches rejected.
- Strict bailiwick for glue and authority data; reject mismatched IDs, questions and oversize replies.
- Per-server RTT tracking with preference for fast servers and back-off for failing ones.
- Cap on referral depth, CNAME chain length, and total upstream queries per client query
  (already partly present) to bound amplification from malicious zones.

**FR8. Negative trust anchors.** `dns.dnssec_skip = ["domain", ...]` plus API
(`/api/dnssec-skip`) and a web UI tab. Each entry may have an expiry. Names at or below an
entry resolve without validation and are logged as such.

**FR9. Observability.** The UI and API show: mode, DNSSEC state, root reachability, delegation and
key cache sizes, and counts of secure / insecure / bogus answers. The query log records DNSSEC
status per query (secure, insecure, bogus, skipped).

**FR10. Config and docs.** New keys are documented in `packaging/holed.example.toml` and README;
the changed default is called out explicitly.

## Non-functional requirements

- **Latency:** warm-cache answers unchanged (p99 < 1 ms at 10k qps on the existing load test);
  cold lookup p99 < 1.5 s for typical names; cold DNSSEC lookup not more than ~2x unvalidated.
- **Resilience:** one unreachable authoritative server must not fail a lookup if others work;
  total lookup deadline stays bounded and configurable.
- **Memory:** delegation, key and answer caches are size-bounded with eviction, not
  "clear everything".
- **Privacy:** with no `upstreams` configured, no query leaves the host except to authoritative servers.
- **Security:** bogus never degrades to insecure. Skipped names only by explicit config.
- **Portability:** works with IPv4-only and dual-stack hosts (`recursive_ipv6` stays opt-in, default off).

## Acceptance criteria

1. Fresh start with no config: `dig cloudflare.com` returns AD; `dig dnssec-failed.org` returns SERVFAIL; no packet goes to 1.1.1.1 or 9.9.9.9 (verified with a packet capture or a blocked-egress test).
2. Adding `dnssec-failed.org` to the skip list makes it resolve without AD; removing it or letting it expire restores SERVFAIL.
3. With outbound port 53 blocked: holed starts, logs the root-unreachable error, answers local and blocked names, returns SERVFAIL for others, and recovers on its own when the network returns.
4. Restart with a populated `cache.db`: first lookups of previously seen zones skip the root/TLD walk.
5. QNAME minimisation: a packet capture shows the root server only receiving the TLD label; a lab server that breaks on minimised queries still resolves via the relaxed fallback.
6. Serve-stale: with all upstream paths down, a previously cached name is still answered after expiry for the configured window, and flagged stale in the log.
7. The existing offline test suite and the live DNSSEC test pass; the load test shows no regression on cache-hit paths.

## Out of scope

Forwarding to DoT/DoH upstreams, aggressive NSEC caching (RFC 8198), DNSSEC algorithm
agility beyond what `miekg/dns` supports, authoritative zone hosting, anycast or multi-node
clustering.

## Resolved questions

- **Q1.** Fallback only with explicit `mode = "hybrid"`; `upstreams` ignored in `recursive`.
- **Q2.** Answer cache is persisted too (expired entries dropped at load, except for serve-stale).
- **Q3.** IPv6 to authoritative servers stays opt-in.
- **Q4.** Root priming follows the root NS TTL, with backoff retry while unreachable.
- **Q5.** Prefetch: 3+ hits and last 10% of TTL.
- **Q6.** NTAs are global only.

No open questions remain.
