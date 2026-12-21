{ bashAccounts, config, lib, pkgs, ... }:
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
  imports = [ "${agenix}/modules/age.nix" ./iptables-tests.nix ];
  boot.epitaph.compiled.enable = true;
  boot.epitaph.compiled.prefetch = true;
  users.groups.readers = { };
  users.groups.from-members.members = [ "reader" ];
  users.groups.from-extra = { };
  users.users.reader = {
    isNormalUser = true;
    group = "readers";
    extraGroups = [ "from-extra" ];
  };
  # Keep a single automatic range so Perl's hash iteration cannot
  # permute the lines when the generation replays its users snippet.
  users.users.visitor.autoSubUidGidRange = false;
  users.allowNoPasswordLogin = true;
  age.identityPaths = [ "${fixture}/key" ];
  age.secrets.message = {
    file = "${fixture}/message.age";
    owner = "reader";
    group = "readers";
  };
  systemd.tmpfiles.rules = [
    "d /run/reader 0700 reader readers -"
    # No such group: the line is reported and left out.
    "d /run/strangers 0700 reader strangers -"
  ];
  system.activationScripts = {
    users.text = lib.mkIf bashAccounts (lib.mkAfter "touch /run/bash-users");
    beforeSecrets = ''
      ${lib.optionalString bashAccounts ''test -n "$BASH_VERSION"''}
      if ! test -e /run/agenix.d; then echo first > /run/order; fi
      shared=second
    '';
    agenixNewGeneration.deps = [ "beforeSecrets" ];
    prepareKey = {
      deps = [ "agenixNewGeneration" ];
      text = ''
        if test -d /run/agenix.d/1 && ! test -e /run/agenix; then
          echo ${if bashAccounts then "$shared" else "second"} >> /run/order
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
    # Only Bash sets this variable.
    needsBash = {
      deps = [ "checkSecret" ];
      text = ''echo "bash ''${BASH_VERSION%%.*}" > /run/needs-bash'';
    };
    # The guest replaces the program of this one.
    damagedProgram = {
      deps = [ "needsBash" ];
      text = ''readlink "/proc/$$/exe" > /run/damaged'';
    };
    lastMarker = {
      deps = [ "damagedProgram" "etc" ];
      # Two snippets that expand $$ share one shell.
      text = ''
        ${pkgs.bash}/bin/bash -c 'readlink "/proc/$PPID/exe"' > /run/last
        echo "$systemConfig" > /run/activated
      '';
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
      home.activation.extra = lib.mkIf bashAccounts "echo active > ~/activated";
      home.file.note.text = "native";
    };
  };
  environment.etc."test-mixed-activation".source =
    if bashAccounts then ../tests/nixos/mixed.sh else ../tests/nixos/accounts.sh;
  environment.etc."test-stock-users".source = pkgs.writeShellScript "stock-users"
    config.system.activationScripts.users.text;
  environment.etc."test-owner" = {
    text = "owned";
    mode = "0640";
    user = "reader";
    group = "readers";
  };
  systemd.services.tests.after = [ "home-manager-reader.service" ];
}
