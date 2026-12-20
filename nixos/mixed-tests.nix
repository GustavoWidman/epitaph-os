{ lib, pkgs, ... }:
let
  agenix = import ./test-agenix-source.nix;
  fixture = pkgs.runCommandLocal "mixed-secret" {
    nativeBuildInputs = [ pkgs.buildPackages.age ];
  } ''
    mkdir "$out"
    age-keygen -o "$out/key" 2>/dev/null
    echo hello | age -r "$(age-keygen -y "$out/key")" -o "$out/message.age"
  '';
in {
  imports = [ "${agenix}/modules/age.nix" ];
  boot.epitaph.compiled.enable = true;
  users.users.reader.isNormalUser = true;
  users.allowNoPasswordLogin = true;
  age.identityPaths = [ "${fixture}/key" ];
  age.secrets.message = {
    file = "${fixture}/message.age";
    owner = "reader";
    group = "users";
  };
  systemd.tmpfiles.rules = [ "d /run/reader 0700 reader users -" ];
  system.activationScripts = {
    beforeSecrets = ''
      if ! test -e /run/agenix.d; then echo first > /run/order; fi
      shared=second
    '';
    agenixNewGeneration.deps = [ "beforeSecrets" ];
    prepareKey = {
      deps = [ "agenixNewGeneration" ];
      text = ''
        if test -d /run/agenix.d/1 && ! test -e /run/agenix; then
          echo "$shared" >> /run/order
        fi
      '';
    };
    agenixInstall.deps = [ "prepareKey" ];
    checkSecret = {
      deps = [ "agenixChown" ];
      text = ''
        false
        cat /run/agenix/message >> /run/order
      '';
    };
    lastMarker = {
      deps = [ "checkSecret" "etc" ];
      text = ''echo "$systemConfig" > /run/activated'';
    };
  };
  boot.postBootCommands = ''
    test "$HOME" = /root &&
      test "$BASH" = "${pkgs.bash}/bin/bash" &&
      test "$(cat /run/activated)" = "$(readlink -f /run/current-system)" &&
      test "$(cat /run/activated)" = "$(readlink -f /run/booted-system)" &&
      echo post-boot > /run/boot-order
  '';
  systemd.services.check-post-boot = {
    wantedBy = [ "sysinit.target" ];
    before = [ "sysinit.target" ];
    unitConfig.DefaultDependencies = false;
    serviceConfig.Type = "oneshot";
    script = ''
      test "$(cat /run/boot-order)" = post-boot
      echo service >> /run/boot-order
    '';
  };
  nix.enable = lib.mkForce true;
  home-manager = {
    useGlobalPkgs = true;
    useUserPackages = true;
    users.reader = {
      home.stateVersion = "26.05";
      manual.manpages.enable = false;
      xdg.mime.enable = false;
      home.activation.extra = "echo active > ~/activated";
    };
  };
  environment.etc."test-mixed-activation".source = ../tests/nixos/mixed.sh;
  systemd.services.tests.after = [ "home-manager-reader.service" ];
}
