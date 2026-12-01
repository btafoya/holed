# Requirements: encrypted DNS for clients (DoT/DoH) with built-in ACME

Status: draft (requirements only; no design or code yet).

## Goal

The OS (and phones, browsers) can use holed as an encrypted resolver exactly like Cloudflare:
`DNSOverTLS=yes` / DoH, with a publicly trusted certificate for a real hostname, no manual trust setup.

## Decisions taken

| Topic | Decision |
|---|---|
| Direction | Clients -> holed encrypted. Encrypted *upstreams* (holed -> Cloudflare) are out of scope. |
| Certificate | Public CA (Let's Encrypt) for a real hostname. |
| ACME | Built into holed (Go). Challenge: DNS-01 via the Cloudflare API. Library: `go-acme/lego` (supports the Cloudflare provider; credentials via `CF_DNS_API_TOKEN`, optional `CF_ZONE_API_TOKEN`, `_FILE` variants for secrets). |
| NixOS | Module passes config through; no `security.acme`. |

## Baseline (from the codebase)

- DoT (`ListenDoT`, tcp-tls) and DoH (`/dns-query`, RFC 8484) already exist in `internal/server/encrypted.go`.
- `[tls] cert/key/dot/doh` in config; `cmd/holed/main.go` loads the pair into an `atomic.Pointer` and re-reads it on SIGHUP.
- Local DNS records exist (needed for split-DNS, see FR5).
- The NixOS service runs as a dynamic user with `CAP_NET_BIND_SERVICE`, so :853 and :443 can bind.
- systemd-resolved strict mode (`DNSOverTLS=yes`) verifies the cert against the name after `#` in `DNS=`
  (e.g. `DNS=192.168.25.5#dns.example.com`), and fails closed (no plaintext downgrade).

## Functional requirements

**FR1. ACME config.** New `[tls.acme]` section: `domains` (non-empty enables ACME), `domains` (the exact hostname, e.g. `dns.example.com`), `email`, `provider = "cloudflare"`,
`token` (Cloudflare API token, inline in the toml), `storage_dir` (account + cert; defaults under the state dir),
`staging` (Let's Encrypt staging for testing). With `acme.enabled`, `tls.cert/key` are not required.

**FR2. Issue.** On start, if no valid cert exists for the configured domains, obtain one via DNS-01 and start the DoT/DoH listeners
once it is available. Failure is logged clearly and retried with back-off; plain DNS keeps serving meanwhile.

**FR3. Renew.** Background renewal before expiry (lego's renewal window, ~30 days left). The new cert is swapped into the
existing `atomic.Pointer` with no restart and no SIGHUP.

**FR4. Persistence.** Account key and cert survive restarts and are written with mode 0600. A restart never re-issues a valid cert
(Let's Encrypt rate limits).

**FR5. Split-DNS / bootstrap.**
- The hostname must resolve to the LAN IP for LAN clients. holed serves it from a local record (already supported); documented.
- DNS-01 propagation checks and the Cloudflare API calls must not depend on holed's own listener being up. ACME uses explicit
  resolvers (config option, default the in-process recursive resolver or a configured fallback) to avoid a boot-time deadlock.

**FR6. NixOS module.** `services.holed.settings.tls.acme` carries domain, email and token like any other toml key (no dedicated options);
open 853/443 in the firewall only when enabled; state dir persists the account and cert.

**FR7. Client docs.** Document, with a worked example for each:
- NixOS host as a client: `services.resolved` with `DNS=<ip>#<host>`, `DNSOverTLS=yes`, and the resolved-vs-holed port 53 conflict
  (resolved's stub on 127.0.0.53 vs holed on the wildcard :53; use `DNSStubListener=no`).
- Android Private DNS (hostname, DoT), browsers (DoH URL `https://<host>/dns-query`).

## Non-functional requirements

- The token is never logged. It lives in the toml by decision; on NixOS that makes it a world-readable Nix store path (accepted risk, see below). Use a token scoped to Zone:Read + DNS:Edit on one zone.
- Renewal must not interrupt DNS service or established DoT/DoH connections.
- No behavior change when `[tls.acme]` is absent. Manual `cert`/`key` keeps working.
- New dependency (`lego`) is accepted but its footprint (binary size, number of providers pulled in) must be checked and kept to Cloudflare only if possible.

## Acceptance criteria

1. With Cloudflare token and a domain, a fresh install obtains a staging cert, then a production cert, with no manual steps.
2. `kdig +tls @<host> example.com` (or `openssl s_client -connect <host>:853 -servername <host>`) shows a Let's Encrypt chain that verifies.
3. A NixOS client with `DNSOverTLS=yes` resolves names through holed; stopping holed's DoT makes it fail closed.
4. A cert within the renewal window is replaced without restart (verified with a short-lived staging cert or an injected clock).
5. Restart does not re-issue a valid cert; ACME failure does not stop plain DNS.

## Answered questions

- **Hostname:** `dns.<domain>`; the exact domain is not yet given (placeholder). The zone must be on Cloudflare.
- **NixOS host as a client:** leave as is (`resolv.conf` stays on 1.1.1.1). Out of scope; FR7 keeps the resolved example as docs only.
- **Clients, day one:** Android Private DNS (DoT), browsers (DoH), systemd-resolved (DoT), routers/other (stubby, cloudflared). Both DoT and DoH are required.
- **Exposure:** LAN only. No port-forwarding; no internet-facing hardening needed.
- **Cloudflare token and domain:** both inline in the toml (`[tls.acme] token`, `domains`), including on NixOS via `services.holed.settings`.
  Consequence accepted by the user: on NixOS the rendered toml is in `/nix/store` (world-readable), so the token is readable by any local user.
  Mitigation: scope the token to one zone with Zone:Read + DNS:Edit only; rotate if the host is shared.

## Deployment target

- Hostname: `dns.h0m3.app` -> `192.168.25.5` (zone `h0m3.app` on Cloudflare).
- holed serves a local A record `dns.h0m3.app -> 192.168.25.5` for LAN clients (split-DNS); no public A record is needed, since DNS-01 only creates `_acme-challenge` TXT records.
- Host config: `services.holed.settings.tls = { dot = ":853"; doh = ":443"; acme = { domains = [ "dns.h0m3.app" ]; email = "..."; token = "..."; }; }`; open TCP 853 and 443 in the firewall.
- Client strings: Android Private DNS `dns.h0m3.app`; DoH `https://dns.h0m3.app/dns-query`; resolved `DNS=192.168.25.5#dns.h0m3.app`.

The ACME `email` is also a toml value (`tls.acme.email`), set in the host config only, not in this repo.

## Open questions

None.

## Next step

Answer the open questions, then `/sc:design` (ACME flow, bootstrap, renewal) and `/sc:workflow`.
