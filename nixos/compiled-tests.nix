# Fixed identities for the two machines that boot the manager directly.
{ config, extendModules, lib, options, pkgs, utils, ... }:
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

  # Inspect the same failed assertions as the toplevel, without building
  # another system (which would in turn run these checks).
  expectFailures = modules: expected: {
    inherit expected;
    expr = map (a: a.message)
      (lib.filter (a: !a.assertion) (extendModules {
        modules = modules ++ [ { boot.epitaph.compiled.strict = true; } ];
      }).config.assertions);
  };
  needsPrerequisite = {
    _file = "ordering.nix";
    system.activationScripts.users.deps = [ "myPrerequisite" ];
  };
  late = { system.activationScripts.myPrerequisite = "echo prepare"; };
  # What compiles the activation, on small configurations.
  tests = [ "test_accounts" "test_tmpfiles" "test_sysctl" "test_agenix" "test_snippets" "test_activation" ];
  # Copies the compiler itself to the directory `nixos`.
  compiler = lib.concatMapStrings (name: ''
    cp ${./. + "/${name}.py"} nixos/${name}.py
  '') (import ./activation-modules.nix);
  dependencyError = "Compiled activation snippet 'users' depends on 'myPrerequisite' "
    + "(declared in ordering.nix), which compiled activation can't run before it. "
    + "Drop the dependency or provide its result before activation.";
  unsupported = {
    _file = "extra.nix";
    home.activation.extra = "echo extra";
  };
  changed = {
    _file = "modified.nix";
    home.activation.installPackages = lib.mkForce "echo different";
  };
  homeErrors = module: settings:
    let
      machine = extendModules {
        modules = [
          { home-manager.users.reader = module; boot.epitaph.compiled.strict = true; }
          settings
        ];
      };
    in map (a: a.message) (lib.filter (a: !a.assertion) machine.config.assertions);
  # What the boot does with the home that `module` adds to.
  homeOf = module: settings:
    let
      machine = extendModules { modules = [ { home-manager.users.reader = module; } settings ]; };
      home = homesOf machine;
      before = (lib.evalModules {
        modules = [ { freeformType = lib.types.anything; config = home.services; } ];
      }).config.home-manager-reader or { } ? before;
    in {
      bash = map (h: h.bash or null) (lib.filter (h: h.name == "reader") home.homes);
      service = home.servicesReport.reader or null;
      beforeLogin = !before;
    };
  # A machine with Home Manager's release in place of its master branch.
  release = import (pkgs.path + "/nixos/lib/eval-config.nix") {
    system = null;
    modules = [
      (builtins.fetchTree {
        type = "github";
        owner = "nix-community";
        repo = "home-manager";
        rev = "8427ce843886296bcba163ed3c6ed4368a676362";
        narHash = "sha256-x/SIRUpSU0EhjeubHPUexVVUCHiPXn2sgLF+W106x8M=";
      } + "/nixos")
      {
        options.boot.epitaph.compiled = lib.mkOption { type = lib.types.raw; };
        config = {
          boot.epitaph.compiled = { inherit (config.boot.epitaph.compiled) homeAfterBoot; }
            // { stage2 = false; strict = false; homeManagerServices = [ ]; };
          nixpkgs = { inherit pkgs; };
          system.stateVersion = "26.05";
          documentation.enable = false;
          users.users.reader.isNormalUser = true;
          home-manager = {
            useGlobalPkgs = true;
            useUserPackages = true;
            backupFileExtension = "bak";
            users.reader = {
              home.stateVersion = "26.05";
              manual.manpages.enable = false;
              programs.bat.enable = true;
              home.file.watched = { text = "first"; onChange = "true"; };
            };
          };
        };
      }
    ];
  };
  homesOf = machine: import ./home.nix {
    inherit (machine) config options;
    inherit lib pkgs utils;
    lateMounts = [ ];
    keepOrdering = false;
  };
  homeTests = lib.optionalAttrs (config ? home-manager.users.reader) {
    testHomeInTheHelper = {
      expr = homeOf { } { };
      expected = { bash = [ null ]; service = null; beforeLogin = false; };
    };
    # A new text of an entry stands here with its digest. Compare what it does
    # with the helper before it goes into home-texts.nix.
    testHomeTexts = {
      expr = (homesOf { inherit config options; }).unreviewed;
      expected = lib.mapAttrs (_: _: { }) config.home-manager.users;
    };
    testHomeTextsOfRelease = {
      expr = let home = homesOf release; in {
        inherit (home) unreviewed servicesReport;
        bash = map (h: h.bash or null) home.homes;
        built = map (h: lib.hasPrefix builtins.storeDir h.plan) home.homes;
      };
      expected = { unreviewed.reader = { }; servicesReport = { }; bash = [ null ]; built = [ true ]; };
    };
    testHomeWithUnknownEntry = {
      expr = homeOf unsupported { };
      expected = { bash = [ "extra (unknown)" ]; service = null; beforeLogin = true; };
    };
    testHomeWithChangedEntry = {
      expr = homeOf { home.activation.linkGeneration = lib.mkForce "echo different"; } { };
      expected = {
        bash = [ "linkGeneration (changed), checkLinkTargets (files are checked and linked together)" ];
        service = null;
        beforeLogin = true;
      };
    };
    testHomeWithChangedSetting = {
      expr = homeOf { home.activation.extra = "export XDG_STATE_HOME=/var/state"; } { };
      expected = { bash = [ ]; service = "'extra' sets XDG_STATE_HOME"; beforeLogin = true; };
    };
    testHomeWithSettingOfItsOwn = {
      expr = (homeOf { home.activation.extra = "export CARGO_HOME=/var/cargo"; } { }).service;
      expected = null;
    };
    testHomeWithUidOfItsOwn = {
      expr = homeOf { home.uid = lib.mkForce 4242; } { };
      expected = {
        bash = [ ];
        service = "Unsupported Home Manager activation for 'reader': home.uid is not the account's uid. "
          + "Add 'reader' to boot.epitaph.compiled.homeManagerServices to keep the regular service.";
        beforeLogin = true;
      };
    };
    testUnknownAfterDeferred = {
      expr = (homeOf {
        home.activation = {
          extra = "echo prepare";
          last = { data = "echo last"; after = [ "extra" ]; before = [ ]; };
        };
      } { boot.epitaph.compiled.homeAfterBoot = lib.mkForce [ "extra" "createControlPath" ]; }).service;
      expected = "Home Manager activation for 'reader': entry 'last' depends on "
        + "'extra' in boot.epitaph.compiled.homeAfterBoot. Remove the dependency or keep "
        + "the regular service with boot.epitaph.compiled.homeManagerServices.";
    };
    testUnknownHomeEntry = {
      expr = homeErrors unsupported { };
      expected = [
        ("Unsupported Home Manager activation for 'reader': 'extra' in extra.nix. "
          + "Add 'extra' to boot.epitaph.compiled.homeAfterBoot to run it after boot, or add "
          + "'reader' to boot.epitaph.compiled.homeManagerServices to keep the regular service.")
      ];
    };
    testCompiledAfterDeferred = {
      expr = homeErrors {
        home.activation.extra = {
          data = "echo prepare";
          before = [ "linkGeneration" ];
          after = [ ];
        };
      } { boot.epitaph.compiled.homeAfterBoot = [ "extra" ]; };
      expected = [
        ("Home Manager activation for 'reader': compiled entry 'linkGeneration' depends on "
          + "'extra' in boot.epitaph.compiled.homeAfterBoot. Remove the dependency or keep "
          + "the regular service with boot.epitaph.compiled.homeManagerServices.")
      ];
    };
    testDeferredCompiledEntry = {
      expr = homeErrors { } { boot.epitaph.compiled.homeAfterBoot = [ "linkGeneration" ]; };
      expected = [
        ("Home Manager activation for 'reader': boot.epitaph.compiled.homeAfterBoot "
          + "cannot defer compiled entry 'linkGeneration'.")
      ];
    };
    testModifiedHomeEntry = {
      expr = map (message: lib.hasInfix "'reader': 'installPackages'" message
        && lib.hasInfix "modified.nix" message) (homeErrors changed { });
      expected = [ true ];
    };
    testHomeService = {
      expr = homeErrors unsupported { boot.epitaph.compiled.homeManagerServices = [ "reader" ]; };
      expected = [ ];
    };
    testAllHomeServices = {
      expr = homeErrors changed { boot.epitaph.compiled.homeManagerServices = "all"; };
      expected = [ ];
    };
  };
  activationTests = lib.debug.throwTestFailures {
    description = "compiled activation tests";
    failures = lib.runTests (homeTests // {
      testActivationLinks = let
        paths = { binsh = "/shell"; usrbinenv = "/env"; };
        managed = paths // { createBinSh = true; createUsrBinEnv = true; };
      in {
        expr = map (import ./activation-links.nix) [
          paths
          (paths // { usrbinenv = null; })
          managed
          (managed // { usrbinenv = null; })
          (paths // { createBinSh = false; createUsrBinEnv = false; })
        ];
        expected = [
          { sh = null; env = "/env"; }
          { sh = null; env = null; }
          { sh = "/shell"; env = "/env"; }
          { sh = "/shell"; env = null; }
          { sh = null; env = null; }
        ];
      };
      testStrictPostBoot = expectFailures [
        { boot.postBootCommands = "echo ready"; }
      ] [ ];
      testOrderingOnly = expectFailures [
        needsPrerequisite
        { system.activationScripts.myPrerequisite = ""; }
      ] [ ];
      testEmpty = expectFailures [
        { system.activationScripts.myAnchor = ""; }
      ] [ ];
      testWhitespace = expectFailures [
        {
          system.activationScripts.users.text = lib.mkAfter "  ";
          system.activationScripts.myAnchor.text = " \t\n";
        }
      ] [ ];
      testLateDependency = expectFailures [ needsPrerequisite late ] [ dependencyError ];
      testLateThroughAnchor = expectFailures [
        { system.activationScripts.users.deps = [ "myAnchor" ]; }
        {
          _file = "ordering.nix";
          system.activationScripts.myAnchor = { text = ""; deps = [ "myPrerequisite" ]; };
        }
        late
        { boot.epitaph.compiled.afterBoot = [ "myPrerequisite" ]; }
      ] [ dependencyError ];
      testAddedCode = expectFailures [
        { _file = "extra.nix"; system.activationScripts.users.text = lib.mkAfter "echo extra"; }
      ] [ "extra.nix added code to compiled activation snippet 'users'. Remove the added code or disable compiled activation." ];
      testCreatedIdentityPath = expectFailures [
        { boot.epitaph.compiled.agenix.createIdentities = [ { path = "/etc/age/unlisted"; } ]; }
      ] [
        ("boot.epitaph.compiled.agenix.createIdentities: /etc/age/unlisted is not in age.identityPaths. "
          + "Add it there so that agenix decrypts with it.")
      ];
      testAfterBootOrder = let
        script = (extendModules {
          modules = [
            late
            {
              system.activationScripts.myAnchor = { text = ""; deps = [ "myPrerequisite" ]; };
              system.activationScripts.finish = { text = "echo finish"; deps = [ "myAnchor" ]; };
              system.activationScripts.cleanup = "echo last";
              boot.epitaph.compiled.afterBoot = lib.mkForce [ "finish" "myPrerequisite" "cleanup" ];
            }
          ];
        }).config.systemd.services.epitaph-after-boot.script;
      in {
        expr = lib.filter (line: lib.any (prefix: lib.hasPrefix prefix line)
          [ "set " "_status=" "trap " "_localstatus=" "echo " "exit " ])
          (lib.splitString "\n" script);
        expected = [
          "set +e"
          "_status=0"
          ''trap "_status=1 _localstatus=\$?" ERR''
          "_localstatus=0" "echo prepare"
          "_localstatus=0" "echo finish"
          "_localstatus=0" "echo last"
          "exit $_status"
        ];
      };
    });
  };

  # Both scripts of a home that installs its packages itself, for home_mixed.
  ownPackages = lib.findFirst (home: home.name == "writer") null (homesOf (extendModules {
    modules = [ {
      home-manager.useUserPackages = lib.mkForce false;
      home-manager.users.writer.home.packages = [
        (pkgs.writeShellScriptBin "own-program" "echo a package of its own")
      ];
    } ];
  })).homes;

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
  system.checks = lib.mkIf config.boot.epitaph.compiled.enable (builtins.seq activationTests [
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
  ]);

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
