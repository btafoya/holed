# Requirements: NixOS support and documentation

Status: draft (requirements only; no design or code yet).

## Goal

A NixOS user can run holed as a declaratively configured system service, with accurate install docs.
Simplest thing that works.

## Decisions taken

| Topic | Decision |
|---|---|
| Flakes | No. Plain `.nix` files, used via `import` / `callPackage`. |
| Module options | `enable`, `package`, free-form `settings` (rendered to TOML), `apiTokenFile`. Nothing else. |
| Firewall | Not automated; user sets `networking.firewall.allowed{TCP,UDP}Ports`. Documented. |
| VM test / CI | None. One manual `nixos-rebuild build-vm` check before merge. |
| Nixpkgs upstreaming | Out of scope. |

## Baseline (from the codebase)

- Pure-Go (`modernc.org/sqlite`), no cgo; web UI is `go:embed`: one static binary.
- `go.mod` requires Go 1.27.0.
- `packaging/holed.service` holds the hardening profile (`DynamicUser`, `StateDirectory=holed`,
  `CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `ExecReload=kill -HUP`).
- Config is TOML (`packaging/holed.example.toml`); state in `/var/lib/holed/*.db`.
- Non-loopback `api.listen` requires `api.token`.
- README has no install section.

## Functional requirements

**FR1. Package.** `packaging/nix/package.nix`: `buildGoModule` for `cmd/holed`. Tests run in build.

**FR2. NixOS module.** `packaging/nix/module.nix` with the options above. Unit mirrors
`packaging/holed.service` hardening and `ExecReload`. The API token is loaded from `apiTokenFile`
at runtime (never in the Nix store).

**FR3. Docs.**
- README: short "Install" section (NixOS, systemd unit, manual) linking to `docs/nixos.md`.
- `docs/nixos.md`: import snippet, minimal config, TLS + token example, firewall ports,
  `services.resolved` port-53 conflict, state location, update procedure.

## Non-functional requirements

- No Go code changes, no new CI or tooling for non-Nix users.
- Secrets never enter the Nix store.
- x86_64-linux and aarch64-linux.

## Acceptance criteria

1. `nix-build` of `package.nix` produces a working binary.
2. A NixOS VM with `services.holed.enable = true;` resolves `example.com` and serves the API on loopback.
3. Non-loopback API without a token fails with holed's existing error.
4. A user following only `docs/nixos.md` reaches (2).

## Answered questions

- **Channel:** `nixos-unstable` only. Verify it ships Go 1.27 before building; if not, override the toolchain.
- **Versioning:** start tagging releases (`v0.x.0`); `package.nix` pins to the tag.
- **Target:** real NixOS host. Verify with a VM build first, then deploy on the host and record the result.

## Open questions

None.

## Next step

`/sc:workflow` for staging.
