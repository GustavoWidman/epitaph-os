{ pkgs, foreignPkgs, ... }:
{
  system.stateVersion = "26.05";
  users.users.root.initialPassword = "epitaph";
  environment.systemPackages = [ pkgs.hello pkgs.curl ];
  environment.etc."foreign/uname".source = "${foreignPkgs.coreutils}/bin/uname";
}
