# holed

Go DNS sinkhole (Pi-hole-style). Pure Go (modernc sqlite, no cgo); web UI is `go:embed`.
GitHub repo (btafoya/holed) is private.

## Commands
- `go vet ./... && go test -race ./...` - CI check; `gofmt -l .` must print nothing
- `HOLED_LIVE=1 go test ./internal/resolver -run TestLiveDNSSEC` - real-DNS DNSSEC check; add each regression domain to its table
- `go run ./cmd/holed -config holed.toml` - run; `-check` validates config
- `nix-build -E 'with import <nixpkgs> {}; callPackage ./packaging/nix/package.nix {}'` - build the Nix package (runs tests)

## Gotchas
- DNSSEC bogus/SERVFAIL: compare `dig +norec @<authoritative NS>` and `delv @1.1.1.1` with what `Recursive` hands the `Validator` before blaming the domain; adding a DNSSEC skip (NTA) can turn SERVFAIL into a forged answer
- Local records are answered before filter and cache (`server/handler.go`); a stale answer after adding a record comes from a downstream cache, not holed
- Config storage paths default to RELATIVE (`gravity.db`...): services need `WorkingDirectory` in the state dir (set in holed.service and module.nix)
- After changing go.mod/go.sum: set `vendorHash = lib.fakeHash` in packaging/nix/package.nix, build, paste the printed hash
- go.mod needs Go 1.27: nixos-25.11 lacks it, use nixpkgs-unstable (see docs/nixos.md)
- `[tls.acme]` (lego, Cloudflare DNS-01): staging certs live in `<dir>/staging`, so toggling `staging` issues a real cert
- `api.doh = true` serves UI/API on the DoH listener (needs tls.doh + api.token); DoH path is `/dns-query`
- Keep secrets (Cloudflare token, API token, personal emails) out of the repo and docs; the NixOS module's `apiTokenFile` keeps the API token out of the Nix store

## Docs
- `docs/requirements-*.md` - requirements per feature; `docs/nixos.md` - NixOS install and encrypted DNS
