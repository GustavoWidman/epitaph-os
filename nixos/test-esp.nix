# A second disk lets the same system mount its ESP on either kernel.
{ pkgs, ... }:
{
  fileSystems."/boot" = {
    device = "/dev/disk/by-label/TESTESP";
    fsType = "vfat";
    options = [ "umask=0077" ];
    noCheck = true;
  };
  environment.etc."test-bootctl".source = "${pkgs.systemd}/bin/bootctl";
  environment.etc."test-cmp".source = "${pkgs.diffutils}/bin/cmp";
}
