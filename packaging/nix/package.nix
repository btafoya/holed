{ lib, buildGoModule }:

buildGoModule {
  pname = "holed";
  version = "0.1.1"; # bump with each git tag
  src = lib.cleanSource ../..;
  vendorHash = "sha256-yvfLvPPgj7B0ZLGQMdCc3S/LXjOq2SLrPhdcPLFFQ3Y=";
  subPackages = [ "cmd/holed" ];
}
