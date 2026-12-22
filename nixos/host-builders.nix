# The packages of a Linux system, with nixpkgs' trivial builders run by the
# host that evaluates it.
#
# A NixOS system is mostly packages, which the binary cache has, held together
# by files that exist only for one configuration: unit files, scripts and
# trees of links. Their builders are shell and Perl scripts that write text,
# and any host runs them to the same result. Here `pkgs.writeText`,
# `pkgs.runCommand`, `pkgs.buildEnv` and the others are the host's, while
# every package, and what a generated script names as its interpreter, is the
# target's.
#
# `host` is nixpkgs for the machine that evaluates, `target` for the Linux
# system the files are for.
{ host, target }:
let
  inherit (target) lib;

  # A module that asks is told that this is a cross build, which it is, and
  # takes the programs it runs from `buildPackages`.
  stdenv = target.stdenv // {
    inherit (host.stdenv) buildPlatform;
  };
  stdenvNoCC = target.stdenvNoCC // {
    inherit (host.stdenvNoCC) buildPlatform mkDerivation;
  };

  trivial = import "${target.path}/pkgs/build-support/trivial-builders" {
    inherit (target) lib config runtimeShell;
    inherit (host) stdenv stdenvNoCC jq lndir shellcheck-minimal;
  };

  # The Linux programs that builders run. Where the host has none, checkers
  # accept what they are given, as the target would reject it when it runs,
  # and the hardware database, which only udev reads, is empty.
  linuxTools = lib.optionalAttrs (!host.stdenv.hostPlatform.isLinux) {
    sudo = tool "visudo" "";
    # Older than any systemd, so that nothing asks it to verify udev rules.
    systemdMinimal = tool "udevadm" "" // { version = "0"; };
    systemd = tool "systemd-hwdb" "touch etc/udev/hwdb.bin";
    libcap-text-verifier = tool "libcap-text-verifier" "";
  };
  tool =
    name: script:
    host.runCommandLocal "${name}-for-other-hosts" { } ''
      mkdir -p $out/bin
      ln -s bin $out/sbin
      cat > $out/bin/${name} <<'EOF'
      #!${host.runtimeShell}
      ${script}
      EOF
      chmod +x $out/bin/${name}
    '';

  pkgs =
    target
    // trivial
    // {
      inherit pkgs stdenv stdenvNoCC;
      inherit (host)
        buildEnv
        lndir
        closureInfo
        nginx-config-formatter
        replaceVars
        replaceVarsWith
        substitute
        ;
      # nixConf runs the package it is given to validate the file. Use
      # the host's copy of the default Nix. A custom Nix may understand
      # different settings, so leave its check to the target.
      formats = host.formats // lib.optionalAttrs (stdenv.buildPlatform != stdenv.hostPlatform) {
        nixConf = args: host.formats.nixConf (args // {
          package = host.nix;
          checkConfig = (args.checkConfig or true) && args.package == target.nix;
        });
      };
      libcap-text-verifier =
        linuxTools.libcap-text-verifier or host.libcap-text-verifier;
      # Writers of scripts and settings, which check what they write.
      writers = import "${target.path}/pkgs/build-support/writers" {
        callPackages = lib.callPackagesWith (pkgs // { inherit (host) gixy; });
      };
      buildPackages = host // linuxTools;
      # depmod is a Linux program. A tree without modules needs none.
      aggregateModules = modules:
        if modules == [ ] then
          lib.makeOverridable ({ name }: host.runCommandLocal name { } "mkdir $out") {
            name = "kernel-modules";
          }
        else
          target.aggregateModules modules;
      makeDBusConf = host.makeDBusConf.override { inherit (target) dbus; };
      callPackage = lib.callPackageWith pkgs;
      # The module system calls this with the configuration's overlays.
      appendOverlays =
        overlays:
        if overlays == [ ] then
          pkgs
        else
          import ./host-builders.nix {
            inherit host;
            target = target.appendOverlays overlays;
          };
    };
in
pkgs
