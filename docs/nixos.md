# Running holed on NixOS

Tracks `nixos-unstable`. No flake: import the module from a checkout or tarball.

## Minimal

```nix
{ ... }: {
  imports = [ /path/to/holed/packaging/nix/module.nix ];

  services.holed.enable = true;

  networking.firewall.allowedUDPPorts = [ 53 ];
  networking.firewall.allowedTCPPorts = [ 53 ];
}
```

Fetching instead of a local path:

```nix
imports = [ "${builtins.fetchTarball "https://github.com/btafoya/holed/archive/refs/tags/v0.1.1.tar.gz"}/packaging/nix/module.nix" ];
```

(Pin a `sha256` on the fetch for reproducibility.)

### Stable channels

holed needs Go 1.27, which `nixos-25.11` lacks. Add `nixpkgs-unstable` as a flake input and set
`services.holed.package = unstable.callPackage /path/to/holed/packaging/nix/package.nix { };`
(this is how the author's host is configured).

## Options

| Option | Meaning |
|---|---|
| `services.holed.enable` | Run the service. |
| `services.holed.package` | Defaults to the package built from `packaging/nix/package.nix`. |
| `services.holed.settings` | Attrset rendered to `holed.toml`. Keys are those of `packaging/holed.example.toml`. |
| `services.holed.apiTokenFile` | File containing `api.token`. Loaded via systemd credentials and substituted at start; never enters the Nix store. |

## Example: LAN-facing with token and DoT

```nix
services.holed = {
  enable = true;
  apiTokenFile = "/run/secrets/holed-token";   # e.g. agenix/sops-nix path
  settings = {
    dns.allow_nets = [ "192.168.0.0/16" "127.0.0.1" ];
    api.listen = "0.0.0.0:8080";               # non-loopback requires a token
  };
};
```

Open the ports you actually use (`53`, the API port, `853`/`443` for DoT/DoH).

## Port 53 conflict

`services.resolved` listens on `127.0.0.53:53`. Either disable it
(`services.resolved.enable = false;`) or bind holed to specific addresses with
`settings.dns.listen`.

## State and operations

- State: `/var/lib/holed` (`gravity.db`, `queries.db`, `cache.db`); the service runs as a dynamic user.
- Config is generated; edit `settings`, then `nixos-rebuild switch`.
- Logs: `journalctl -u holed`.
- Reload certificates: `systemctl reload holed` (SIGHUP).
- Update: bump the checkout/tarball tag. When Go dependencies change, `vendorHash` in
  `packaging/nix/package.nix` must be updated (set it to `lib.fakeHash`, build, copy the printed hash).

## Encrypted DNS (DoT/DoH) with Let's Encrypt

holed obtains and renews its own certificate (DNS-01 on Cloudflare). The token is a secret
inline in the toml, so on NixOS it ends up in the world-readable Nix store; use a token scoped
to one zone (Zone:Read + DNS:Edit).

```nix
services.holed.settings.tls = {
  dot = ":853";
  doh = ":443";
  acme = {
    domains = [ "dns.example.com" ];
    email = "you@example.com";
    token = "<cloudflare token>";
  };
};
networking.firewall.allowedTCPPorts = [ 853 443 ];
```

Add a local record so LAN clients resolve `dns.example.com` to the host
(`POST /api/records`). Clients: Android Private DNS `dns.example.com`; DoH
`https://dns.example.com/dns-query`; systemd-resolved `DNS=<host-ip>#dns.example.com` with `DNSOverTLS=yes`.
Set `acme.staging = true` first to test without rate limits.

To serve the web UI on the same HTTPS listener as DoH, set `services.holed.settings.api.doh = true;`
(`tls.doh` and an API token are required) and browse `https://dns.example.com/`; DoH stays at `/dns-query`.
The loopback/LAN `api.listen` port keeps working unless you set `api.listen = ""`.
