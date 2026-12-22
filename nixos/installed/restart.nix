# Tells NixOS's tools whether the next start brings another kernel. They
# compare links of the running system, which on Epitaph is Epitaph's half of
# the generation, with those of another.
{ kernel, initrd }:
{ config, lib, pkgs, ... }:
let
  links = "{initrd,kernel,kernel-modules}";
  # The links right in the profile are those of Linux. A generation without the
  # module has no half, and the next start is one of NixOS.
  ofNixOS = "/nix/var/nix/profiles/system/${links})";
  ofEpitaph = "/nix/var/nix/profiles/system/epitaph/${links} || :)";
  compare = script:
    if lib.hasInfix ofNixOS script then lib.replaceStrings [ ofNixOS ] [ ofEpitaph ] script
    else throw ''
      Epitaph does not know how this release of NixOS tells whether system.autoUpgrade has to restart the machine.
      Set boot.epitaph.configuration.system.autoUpgrade.allowReboot = lib.mkForce false.'';
in
{
  options.systemd.services = lib.mkOption {
    type = lib.types.attrsOf (lib.types.submodule ({ name, ... }: {
      options.script = lib.mkOption {
        apply = script:
          if name == "nixos-upgrade" && config.system.autoUpgrade.allowReboot then compare script else script;
      };
    }));
  };

  # Epitaph has no modules, so what looks for some finds what it finds without
  # the link.
  config.system.systemBuilderCommands = ''
    ln -s ${kernel} "$out/kernel"
    ln -s ${initrd} "$out/initrd"
    ln -s ${pkgs.emptyDirectory} "$out/kernel-modules"
  '';
}
