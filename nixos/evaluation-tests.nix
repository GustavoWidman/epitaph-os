# What the modules say of other configurations than those that boot: which they
# refuse, and what they make of a home. Each test evaluates the whole machine once
# more, and no machine is built from them: nixos/test_evaluation.py has Nix
# evaluate them, all in one go.
{ config, extendModules, lib, options, pkgs, utils, ... }:
let
  late = { system.activationScripts.myPrerequisite = "echo prepare"; };
  unsupported = {
    _file = "extra.nix";
    home.activation.extra = "echo extra";
  };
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
        service = "Unsupported Home Manager activation for 'reader': "
          + "home.uid is not the account's uid";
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
        + "'extra' in boot.epitaph.compiled.homeAfterBoot";
    };
    testDeferredCompiledEntry = {
      expr = (homeOf { } { boot.epitaph.compiled.homeAfterBoot = [ "linkGeneration" ]; }).service;
      expected = "Home Manager activation for 'reader': boot.epitaph.compiled.homeAfterBoot "
        + "cannot defer compiled entry 'linkGeneration'";
    };
    testRequestedService = {
      expr = (homeOf { } { boot.epitaph.compiled.homeManagerServices = [ "reader" ]; }).service;
      expected = "regular service requested";
    };
  };
  tests = homeTests // {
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
    # White space is no code, so the manager still runs such a snippet itself.
    testChangedSnippet = {
      expr = map (code: (lib.findFirst (s: s.name == "users") null (extendModules {
        modules = [ { system.activationScripts.users.text = lib.mkAfter code; } ];
      }).config.system.build.epitaphActivation.activationInputs.snippets).reason) [ " \t\n" "echo extra" ];
      expected = [ null "modified snippet" ];
    };
    testRefused = {
      expr = map (a: a.message) (lib.filter (a: !a.assertion) (extendModules {
        modules = [ {
          boot.epitaph.compiled = {
            agenix.createIdentities = [ { path = "/etc/age/unlisted"; } ];
            afterBoot = [ "missing" ];
          };
        } ];
      }).config.assertions);
      expected = [
        ("boot.epitaph.compiled.agenix.createIdentities: /etc/age/unlisted is not in age.identityPaths. "
          + "Add it there so that agenix decrypts with it.")
        ("boot.epitaph.compiled.afterBoot names 'missing', "
          + "which is no activation script that this configuration adds.")
      ];
    };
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
  };
in
{
  system.build.evaluationTests = {
    names = lib.attrNames tests;
    failures = lib.runTests (lib.mapAttrs (name: test: test // {
      expr = builtins.addErrorContext "while evaluating the test ${name}" test.expr;
    }) tests);
  };
}
