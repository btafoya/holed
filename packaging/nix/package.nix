{ lib, buildGoModule }:

buildGoModule {
  pname = "holed";
  version = "0.1.1"; # bump with each git tag
  src = lib.cleanSource ../..;
  vendorHash = "sha256-9l+xeR+NH55or+Z8UNPL0RFKoftKooCFtRSTXiC1Z6Q=";
  subPackages = [ "cmd/holed" ];
}
