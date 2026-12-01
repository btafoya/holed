{ config, lib, pkgs, ... }:

let
  cfg = config.services.holed;
  toml = pkgs.formats.toml { };
  # Secret is substituted at start so it never lands in the Nix store.
  settings = lib.recursiveUpdate cfg.settings
    (lib.optionalAttrs (cfg.apiTokenFile != null) { api.token = "@API_TOKEN@"; });
  template = toml.generate "holed.toml" settings;
in
{
  options.services.holed = {
    enable = lib.mkEnableOption "holed DNS sinkhole";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
    };
    settings = lib.mkOption {
      type = toml.type;
      default = { };
      description = "Contents of holed.toml; keys as in packaging/holed.example.toml.";
    };
    apiTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "File holding api.token. Read at start, not copied to the store.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.holed = {
      description = "holed DNS sinkhole";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStartPre = lib.mkIf (cfg.apiTokenFile != null) (pkgs.writeShellScript "holed-config" ''
          install -m600 ${template} "$RUNTIME_DIRECTORY/holed.toml"
          ${pkgs.replace-secret}/bin/replace-secret @API_TOKEN@ "$CREDENTIALS_DIRECTORY/api-token" "$RUNTIME_DIRECTORY/holed.toml"
        '');
        ExecStart = "${cfg.package}/bin/holed -config ${
          if cfg.apiTokenFile != null then "/run/holed/holed.toml" else template}";
        ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
        LoadCredential = lib.optional (cfg.apiTokenFile != null) "api-token:${cfg.apiTokenFile}";
        RuntimeDirectory = "holed";
        StateDirectory = "holed";
        WorkingDirectory = "%S/holed"; # holed's default db paths are relative
        DynamicUser = true;
        AmbientCapabilities = "CAP_NET_BIND_SERVICE";
        CapabilityBoundingSet = "CAP_NET_BIND_SERVICE";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        Restart = "on-failure";
      };
    };
  };
}
