# Give the activation compiler the pre-merge environment on the mixed
# disk. Other modules in the pinned nixpkgs still read createBinSh.
{ config, lib, modulesPath, ... }:
let
  environment = removeAttrs config.environment [ "createBinSh" ];
  shell = environment.binsh;
  snippet = ''
    # Create the required /bin/sh symlink; otherwise lots of things
    # (notably the system() function) won't work.
    mkdir -p /bin
    chmod 0755 /bin
    ln -sfn "${shell}" /bin/.sh.tmp
    mv /bin/.sh.tmp /bin/sh # atomically replace /bin/sh
  '';
  recognize = import ./legacy-binsh.nix;
in {
  disabledModules = [ ./activation.nix ];
  imports = [
    (args@{ config, pkgs, utils, ... }: import ./activation.nix (args // {
      config = config // { inherit environment; };
      inherit pkgs utils;
    }))
    {
      _file = "${modulesPath}/config/shells-environment.nix";
      system.activationScripts.binsh.text = lib.mkForce snippet;
    }
  ];

  assertions = [{
    assertion = recognize environment snippet == shell
      && recognize environment (snippet + "\n") == null
      && recognize (environment // { binsh = "${shell}-other"; }) snippet == null;
    message = "Only the exact legacy binsh snippet with the configured shell may compile.";
  }];

  environment.etc."test-legacy-binsh".text = ''
    set -eux
    test ! -L /bin
    test "$(stat -c %a /bin)" = 755
    test "$(readlink /bin/sh)" = "${shell}"
    grep -E '^binsh[[:space:]]+native' /run/current-system/epitaph-activation-report
  '';
}
