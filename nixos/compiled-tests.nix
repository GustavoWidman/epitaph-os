# Fixed identities for the two machines that boot the manager directly.
{ config, extendModules, lib, pkgs, utils, ... }:
let
  # Only build the two unit directories. Evaluating another toplevel
  # would include this check again. Keep the fixtures independent of
  # any units the booted test machine itself asks to keep.
  units = keepUnits: extra:
    let
      machine = extendModules {
        modules = [ { boot.epitaph.compiled.keepUnits = lib.mkForce keepUnits; } extra ];
      };
    in machine.config.environment.etc."systemd/system".source;

  # What compiles the activation, on small configurations.
  tests = [ "test_accounts" "test_tmpfiles" "test_sysctl" "test_agenix" "test_snippets" "test_activation" ];
  # Copies the compiler itself to the directory `nixos`.
  compiler = lib.concatMapStrings (name: ''
    cp ${./. + "/${name}.py"} nixos/${name}.py
  '') (import ./activation-modules.nix);

  # Both scripts of a home that installs its packages itself, for home_mixed.
  ownPackages = let
    machine = extendModules {
      modules = [ {
        home-manager.useUserPackages = lib.mkForce false;
        home-manager.users.writer.home.packages = [
          (pkgs.writeShellScriptBin "own-program" "echo a package of its own")
        ];
      } ];
    };
  in lib.findFirst (home: home.name == "writer") null (import ./home.nix {
    inherit (machine) config options;
    inherit lib pkgs utils;
    lateMounts = [ ];
    keepOrdering = false;
  }).homes;

  server = config.services.headscale.enable;
  accounts = {
    nscd = 901;
    sshd = 902;
    systemd-oom = 903;
  } // lib.optionalAttrs server {
    dhcpcd = 904;
    loki = 905;
    node-exporter = 906;
    redis-cache = 907;
    headscale = 911;
  };
in
{
  boot.epitaph.compiled.enable = true;
  # The same services without any program, for the tests that switch.
  specialisation.plain-scripts.configuration.boot.epitaph.compiled.serviceScripts = false;
  # nixos-version contains the names of the specialisations, and a
  # specialisation has none itself. The two would differ in their packages and
  # so in the D-Bus configuration, and a switch would reload the bus.
  system.tools.nixos-version.enable = false;
  # Only the after_boot test creates the directory. Boot and normal
  # switches must leave every unit healthy.
  boot.epitaph.compiled.afterBoot = lib.mkIf (!server) [ "testFailure" "testMarker" ];
  system.activationScripts = lib.mkIf config.boot.epitaph.compiled.enable (if server then {
    # The last line says what runs it at boot: the manager or Bash.
    testProgram = ''
      if ! [ -e /run/test-program ]; then
        for name in one two; do
          printf '%s\n' "$name" >> /run/test-program
        done
        readlink "/proc/$$/exe" >> /run/test-program
      fi
    '';
  } else {
    testFailure = ''
      if [ -d /run/test-after-boot ]; then
        false
        echo continued > /run/test-after-boot/marker
      fi
    '';
    testMarker = ''
      if [ -d /run/test-after-boot ]; then
        echo finished >> /run/test-after-boot/marker
      fi
    '';
  });
  systemd.services.tests.after = lib.mkIf (!server && config.boot.epitaph.compiled.enable)
    [ "epitaph-after-boot.service" ];

  # Prefetch is opt-in. The x86_64 machines boot with it so the suites
  # cover both settings, and aarch64 keeps the default.
  boot.epitaph.compiled.prefetch = lib.mkDefault pkgs.stdenv.hostPlatform.isx86_64;
  environment.etc."test-home-packages" = lib.mkIf (config ? home-manager.users.writer) {
    text = "${ownPackages.generation} ${ownPackages.partial}\n";
  };
  environment.etc."test-prefetch".text =
    if config.boot.epitaph.compiled.prefetch then "on" else "off";
  system.checks = lib.mkIf config.boot.epitaph.compiled.enable [
    (lib.mkIf (config ? home-manager.users.reader) (pkgs.runCommandLocal "test-home-mounts" {
      nativeBuildInputs = with pkgs.buildPackages; [ python3 openssl jq shfmt ];
      spec = config.system.build.epitaphActivation.spec;
    } ''
      mkdir nixos
      ${compiler}
      # Use the real compiler inputs, adding one late mount at a time.
      check() {
        jq --arg mount "$1" '.strict = true | .mountPoints += [$mount]' "$spec" > late.json
        if python3 nixos/activation.py late.json result 2>error; then
          echo "unexpected success for mount $1"
          exit 1
        fi
        grep -F "Home Manager for reader: target $2 would be hidden by later mount $1." error |
          grep -F boot.epitaph.compiled.homeManagerServices
      }
      check /home /home/reader
      check /home/reader/.local/state/home-manager /home/reader/.local/state/home-manager/gcroots/current-home
      check /home/reader/.local/state/nix /home/reader/.local/state/nix/profiles/home-manager
      check /home/reader/.cache /home/reader/.cache/bat
      touch "$out"
    ''))
    (pkgs.runCommandLocal "test-activation" {
      nativeBuildInputs = with pkgs.buildPackages; [ python3 shfmt ];
    } ''
      mkdir nixos
      ${compiler}
      ${lib.concatMapStrings (name: ''
        cp ${../tests/nixos + "/${name}.py"} ${name}.py
      '') tests}
      PYTHONPATH=nixos python3 -m unittest ${toString tests}
      touch "$out"
    '')
    (pkgs.runCommandLocal "test-prefetch" {
      nativeBuildInputs = [ (pkgs.buildPackages.python3.withPackages (p: [ p.pyelftools ])) ];
      PREFETCH_NFT = "${pkgs.nftables}/bin/nft";
      PREFETCH_SYSCTL = "${pkgs.systemd}/lib/systemd/systemd-sysctl";
    } ''
      mkdir nixos
      cp ${./prefetch.py} nixos/prefetch.py
      cp ${../tests/nixos/test_prefetch.py} test_prefetch.py
      python3 -m unittest test_prefetch
      touch "$out"
    '')
    (pkgs.runCommandLocal "test-compiled-units" { } ''
      cd ${units [ ] { }}
      for unit in systemd-repart.socket systemd-repart@.service systemd-pcrlock.socket \
        systemd-tpm2-setup.service systemd-ask-password-console.path systemd-factory-reset.socket \
        sockets.target.wants/systemd-repart.socket sysinit.target.wants/systemd-tpm2-setup.service
      do
        test ! -e "$unit" && test ! -L "$unit" || { echo "unexpected $unit"; exit 1; }
      done
      test -f systemd-journal-flush.service
      test -f systemd-machined.service
      cd ${units [ "systemd-repart.socket" ] { systemd.tpm2.enable = true; }}
      test -f sockets.target.wants/systemd-repart.socket
      test -f systemd-repart@.service
      test -f sysinit.target.wants/systemd-tpm2-setup.service
      test -f systemd-pcrlock.socket
      touch "$out"
    '')
  ];

  boot.epitaph.translator.saveForLogins = true;
  # Exercise both ways to declare the scratch tmpfs on direct boots.
  boot.tmp.useTmpfs = lib.mkDefault (!server);
  fileSystems."/tmp" = lib.mkIf (!config.boot.tmp.useTmpfs) {
    device = "tmpfs";
    fsType = "tmpfs";
    options = [ "mode=1777" ];
  };
  users.mutableUsers = false;
  # The test machines have no password login.
  users.allowNoPasswordLogin = true;
  users.users = lib.mapAttrs (_: uid: { inherit uid; }) accounts;
  users.groups = lib.mapAttrs (_: gid: { inherit gid; }) (accounts // {
    systemd-coredump = 908;
  } // lib.optionalAttrs server {
    podman = 909;
    resolvconf = 910;
  });
}
