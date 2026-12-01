# holed

Go DNS sinkhole (Pi-hole-style). Pure Go (modernc sqlite, no cgo); web UI is `go:embed`.
GitHub repo (btafoya/holed) is private.

## Commands
- `go vet ./... && go test -race ./...` - CI check; `gofmt -l .` must print nothing
- `go run ./cmd/holed -config holed.toml` - run; `-check` validates config
- `nix-build -E 'with import <nixpkgs> {}; callPackage ./packaging/nix/package.nix {}'` - build the Nix package (runs tests)

## Gotchas
- Config storage paths default to RELATIVE (`gravity.db`...): services need `WorkingDirectory` in the state dir (set in holed.service and module.nix)
- After changing go.mod/go.sum: set `vendorHash = lib.fakeHash` in packaging/nix/package.nix, build, paste the printed hash
- go.mod needs Go 1.27: nixos-25.11 lacks it, use nixpkgs-unstable (see docs/nixos.md)
- `[tls.acme]` (lego, Cloudflare DNS-01): staging certs live in `<dir>/staging`, so toggling `staging` issues a real cert
- `api.doh = true` serves UI/API on the DoH listener (needs tls.doh + api.token); DoH path is `/dns-query`
- Keep secrets (Cloudflare token, API token, personal emails) out of the repo and docs; the NixOS module's `apiTokenFile` keeps the API token out of the Nix store

## Docs
- `docs/requirements-*.md` - requirements per feature; `docs/nixos.md` - NixOS install and encrypted DNS
