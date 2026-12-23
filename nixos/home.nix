# Compile only the legacy file activator of Home Manager's NixOS module.
{ config, options, lib, pkgs, utils, lateMounts, keepOrdering }:
let
  cfg = config.boot.epitaph.compiled;
  hm = config.home-manager;
  all = if options ? home-manager.users then hm.users else { };
  enabled = if cfg.homeManagerServices == "all" || cfg.stage2
    then { } else removeAttrs all cfg.homeManagerServices;

  compile = name: user:
    let
      inherit (user) home xdg;
      inherit (home) activation;
      opts = options.home-manager.users.valueMeta.attrs.${name}.configuration.options;
      modules = dirOf (builtins.head opts.home.file.declarations);
      hmLib = import (modules + "/lib/stdlib-extended.nix") lib;
      sources = lib.filter (file: builtins.pathExists (modules + "/${file}"))
        [ "files.nix" "home-environment.nix" "systemd.nix" "programs/bat.nix" ];
      module = file: lib.toFunction (import (modules + "/${file}"));
      # What a module asks for beyond the arguments that `generate` gives it.
      # Such a module can't be read, so its entries are unknown.
      missing = lib.filterAttrs (_: names: names != [ ]) (lib.genAttrs sources (file:
        lib.attrNames (lib.filterAttrs (_: optional: !optional)
          (removeAttrs (lib.functionArgs (module file)) [ "config" "lib" "pkgs" ]))));
      needs = file: "${file} needs ${lib.concatMapStringsSep " and " (arg: "'${arg}'") missing.${file}}";
      # The same for the module that defines an entry.
      unread = entry: map needs (lib.filter (file: lib.any
        (d: toString d.file == toString (modules + "/${file}")) (definitions entry)) (lib.attrNames missing));
      # The entries that Home Manager's own modules make of a configuration,
      # and the script around them.
      generate = args: let
        original = file: lib.optionalAttrs (builtins.elem file sources && !(missing ? ${file}))
          (module file (args // { lib = hmLib; })).config;
        entries = part:
          if part._type or null == "if" then entries part.content
          else if part._type or null == "merge" then lib.foldl' (all: next: all // entries next) { } part.contents
          else part.home.activation or { };
      in {
        entries = lib.foldl' (all: file: all // entries (original file)) { } sources;
        script = (original "home-environment.nix").home.activationPackage or "";
      };
      # Exact, with the generated store paths, and without the overrides of
      # the user's own modules.
      expected = (generate { config = user; inherit pkgs; }).entries;
      texts = import ./home-texts.nix { inherit lib pkgs user generate; };
      compiled = builtins.intersectAttrs expected activation;
      deferred = lib.filterAttrs (entry: _: builtins.elem entry cfg.homeAfterBoot)
        (removeAttrs activation (lib.attrNames compiled));
      ordered = lib.filter (entry: deferred ? ${entry.name})
        (hmLib.hm.dag.topoSort activation).result;
      # Each edge crossing from deferred work to what runs before login is
      # impossible at boot, whether expressed with "before" or "after".
      conflicts = lib.concatMap (entry: map (dep: {
        assertion = false;
        message = "Home Manager activation for '${name}': "
          + lib.optionalString (compiled ? ${entry}) "compiled " + "entry '${entry}' depends on "
          + "'${dep}' in boot.epitaph.compiled.homeAfterBoot. Remove the dependency or keep "
          + "the regular service with boot.epitaph.compiled.homeManagerServices.";
      }) (lib.filter (dep: builtins.elem dep activation.${entry}.after
        || builtins.elem entry deferred.${dep}.before) (lib.attrNames deferred))
      ) (lib.attrNames (removeAttrs activation (lib.attrNames deferred)));

      check = entry: source: assertion: {
        inherit assertion entry;
        message = "Unsupported Home Manager activation for '${name}': '${entry}' in ${source}. "
          + (if expected ? ${entry} || unread entry != [ ] then "Add " else
            "Add '${entry}' to boot.epitaph.compiled.homeAfterBoot to run it after boot, or add ")
          + "'${name}' to boot.epitaph.compiled.homeManagerServices to keep the regular service.";
      };
      definitions = entry: lib.filter (d: d.value ? ${entry}) opts.home.activation.definitionsWithLocations;
      checks = conflicts ++ lib.mapAttrsToList (entry: value:
        if builtins.elem entry cfg.homeAfterBoot then {
          assertion = !(expected ? ${entry});
          message = "Home Manager activation for '${name}': boot.epitaph.compiled.homeAfterBoot "
            + "cannot defer compiled entry '${entry}'.";
        } else check entry (lib.concatStringsSep ", " (map (d: d.file) (definitions entry) ++ unread entry))
          (expected ? ${entry} && value.data == expected.${entry}.data)
      ) activation ++ map (entry: check entry "Home Manager's modules" (texts.known entry)) (lib.attrNames compiled) ++ [
        {
          assertion = texts.known "script";
          message = "Unsupported Home Manager activation for '${name}': "
            + lib.concatStringsSep ", " ([ "unknown script around the entries" ] ++ map needs (lib.attrNames missing)) + ". "
            + "Add '${name}' to boot.epitaph.compiled.homeManagerServices to keep the regular service.";
        }
        {
          # Home Manager's script compares it with the number it runs as.
          assertion = home.uid or null == null || home.uid == account.uid;
          message = "Unsupported Home Manager activation for '${name}': home.uid is not the account's uid. "
            + "Add '${name}' to boot.epitaph.compiled.homeManagerServices to keep the regular service.";
        }
        (check "installPackages" "home-manager.useUserPackages" hm.useUserPackages)
        (removeAttrs (check "linkGeneration" "home.homeDirectory" (home.homeDirectory == account.home
          && home.username == account.name && account.enable && !hm.startAsUserService)) [ "entry" ])
        (check "linkGeneration" "home.fileActivator" (home.fileActivator or "legacy" == "legacy"
          && home.activationGenerateGcRoot
          && hm.backupCommand or null == null && home.backupCommand or null == null))
        (check "batCache" "programs.bat.package" (!(activation ? batCache)
          || (user.programs.bat.package == pkgs.bat && pkgs.bat.version == pkgs.buildPackages.bat.version)))
      ];

      # What the helper does not know runs in Bash, in its place among what
      # the helper does. Files are checked and linked by one of the two.
      failed = lib.filter (c: !c.assertion) checks;
      unknown = lib.unique (lib.catAttrs "entry" failed);
      files' = [ "checkLinkTargets" "linkGeneration" ];
      inBash = lib.unique (unknown ++ lib.optionals (lib.any (e: builtins.elem e unknown) files') files');
      # An entry in Bash can change what the rest goes by. The helper has it
      # from the build, so all of such a home stays in Bash.
      settings = [ "HOME" "XDG_CACHE_HOME" "XDG_STATE_HOME" "HOME_MANAGER_BACKUP_EXT"
        "HOME_MANAGER_BACKUP_OVERWRITE" "HOME_MANAGER_BACKUP_COMMAND" "DRY_RUN" "VERBOSE"
        "hmDriverVersion" "oldGenPath" ];
      sets = data: setting: lib.any (text: lib.hasInfix text "\n${data}")
        ([ "unset ${setting}" ] ++ map (before: "${before}${setting}=") [ "\n" "\t" " " ";" "(" "&" "|" ]);
      changed = lib.concatMap (entry: map (setting: "'${entry}' sets ${setting}")
        (lib.filter (sets activation.${entry}.data) settings)) (lib.filter own unknown);
      own = entry: !(expected ? ${entry}) || activation.${entry}.data != expected.${entry}.data;
      whole = map (c: c.message) (lib.filter (c: !(c ? entry)) failed) ++ changed;
      # The names only: where an entry is defined can be another source tree.
      why = entry:
        if !(expected ? ${entry}) then lib.concatStringsSep ", " ([ "unknown" ] ++ unread entry)
        else if activation.${entry}.data != expected.${entry}.data then "changed"
        else if builtins.elem entry unknown then "unsupported settings or Home Manager version"
        else "files are checked and linked together";

      account = config.users.users.${name};
      service = "home-manager-${utils.escapeSystemdPath account.name}";
      generation = toString home.activationPackage;
      pending = "/run/epitaph-home-${account.name}-${baseNameOf generation}";
      files = lib.lists.sortOn (f: lib.stringLength f.target)
        (lib.filter (f: f.enable) (lib.attrValues home.file));
      script = data: toString (pkgs.writeShellScript "home-manager-after-boot" ''
        set -eu -o pipefail
        ${user.lib.bash.initHomeManagerLib}
        # What a live, quiet activation exports to its entries.
        export VERBOSE_ECHO=true VERBOSE_ARG= VERBOSE_RUN=true DRY_RUN_CMD= DRY_RUN_NULL=/dev/null
        ${data}
      '');
      # Release 26.05 has no function for it. It is the same there.
      sourceOf = user.lib.file.sourceStorePath or (f:
        if builtins.hasContext (toString f.source) then f.source
        else builtins.path { path = f.source; name = user.lib.strings.storeFileName (baseNameOf f.source); });
      hook = f: {
        target = "${account.home}/${f.target}";
        source = toString (sourceOf f);
        script = script f.onChange;
      };
      cache = pkgs.runCommandLocal "bat-cache" { } ''
        export HOME=$TMPDIR BAT_CACHE_PATH=$out
        export BAT_CONFIG_DIR=${lib.escapeShellArg "${user.home-files}/${lib.removePrefix (account.home + "/") xdg.configHome}/bat"}
        ${lib.getExe pkgs.buildPackages.bat} cache --build
        test -s "$out/syntaxes.bin"
        test -s "$out/themes.bin"
        # bat checks the major and minor release. Its optional creation
        # time would make the output depend on the build clock.
        grep -Fx 'bat_version: ${pkgs.bat.version}' "$out/metadata.yaml" > version
        mv version "$out/metadata.yaml"
      '';
      state = xdg.stateHome;
      profiles = [ "${account.home}/.nix-profile" "${state}/nix/profile"
        "/nix/var/nix/profiles/per-user/${account.name}/profile" ];
      spec = pkgs.writeText "home-spec.json" (builtins.toJSON {
        inherit generation;
        home = account.home;
        files = toString user.home-files;
        current = "${state}/home-manager/gcroots/current-home";
        profile = if hm.enableLegacyProfileManagement then "${state}/nix/profiles/home-manager" else null;
        afterBoot = map (entry: script entry.data) ordered;
        extension = if hm.backupFileExtension != null then hm.backupFileExtension
          else home.backupFileExtension or null;
        overwrite = hm.overwriteBackup or false || home.overwriteBackup or false;
        forced = map (f: f.target) (lib.filter (f: f.force) files);
        hooks = map hook (lib.filter (f: f.onChange != "") files);
        nix = "${config.nix.package}/bin";
        manifests = lib.concatMap (file: map (p: "${p}/${file}") profiles) [ "manifest.json" "manifest.nix" ];
        cache = if activation ? batCache then {
          source = toString cache;
          target = "${xdg.cacheHome}/bat";
        } else null;
      });
      plan = pkgs.runCommandLocal "home-activation" { } ''
        ${pkgs.buildPackages.python3}/bin/python3 ${./home.py} ${spec} "$out"
      '';
      # Home Manager's own script, with the helper in place of what it knows.
      helper = step: "/usr/lib/epitaph/home-activate ${plan} --step ${step}\n";
      byHelper = lib.mapAttrs (entry: call: { inherit (activation.${entry}) data; inherit call; })
        (removeAttrs (builtins.intersectAttrs compiled {
          checkLinkTargets = helper "check";
          writeBoundary = "if (( $hmDriverVersion < 1 )); then ${helper "profile \"$genProfilePath\""}fi\n";
          linkGeneration = helper "link";
          installPackages = helper "packages";
          batCache = helper "cache";
          # No user manager runs before the first login.
          reloadSystemd = "";
        }) inBash);
      partial = pkgs.runCommandLocal "home-partial" { } ''
        ${pkgs.buildPackages.python3}/bin/python3 ${./home-partial.py} ${pkgs.writeText "entries.json" (builtins.toJSON {
          inherit plan;
          activate = "${generation}/activate";
          entries = byHelper // lib.mapAttrs (_: entry: { inherit (entry) data; call = ""; }) deferred;
        })} "$out"
      '';
    in {
      inherit checks texts;
      reason = let
        paths = [ account.home "${state}/home-manager/gcroots/current-home" ]
          ++ lib.optional hm.enableLegacyProfileManagement "${state}/nix/profiles/home-manager"
          ++ lib.optional (activation ? batCache) "${xdg.cacheHome}/bat";
        late = lib.findFirst (m: lib.any (path: path == m || lib.hasPrefix (m + "/") path) paths)
          null lateMounts;
      in if whole != [ ] then
          # A diagnostic may name the defining module in a different
          # source tree. The boot report needs only the entry.
          lib.concatMapStringsSep "; " (message: builtins.head (lib.splitString " in /" message)) whole
        else if late != null then "home uses later mount ${late}"
        else null;
      manifest = {
        inherit generation pending;
        name = account.name;
        unit = "${service}.service";
        setpriv = lib.getExe' pkgs.util-linux "setpriv";
        plan = toString plan;
      } // lib.optionalAttrs (inBash != [ ]) {
        partial = toString partial;
        # Nothing to finish after the boot.
        pending = lib.optionalString (ordered != [ ]) pending;
        # For the report. The manager does not get it.
        bash = lib.concatMapStringsSep ", " (entry: "${entry} (${why entry})") inBash;
      };
      services = {
        ${service}.before = lib.mkIf (!keepOrdering && inBash == [ ]) (lib.mkForce [ ]);
        "epitaph-${service}" = lib.mkIf (inBash == [ ] || ordered != [ ]) {
          description = "Finish Home Manager activation for ${account.name}";
          wantedBy = [ "multi-user.target" ];
          after = [ "multi-user.target" "nix-daemon.socket" ];
          unitConfig = { DefaultDependencies = false; ConditionPathExists = pending; };
          restartIfChanged = false;
          path = (with pkgs; [ bash coreutils diffutils findutils gettext gnugrep gnused jq ncurses ])
            ++ home.extraActivationPath ++ [ config.nix.package ];
          environment = { HOME = account.home; USER = account.name; };
          serviceConfig = {
            User = account.name;
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "/usr/lib/epitaph/home-activate ${plan} ${pending}";
          };
        };
      };
    };
  users = lib.mapAttrs compile enabled;
  native = lib.filterAttrs (_: u: cfg.strict || u.reason == null) users;
in {
  assertions = lib.concatMap (u: u.checks) (lib.attrValues users);
  servicesReport = lib.mapAttrs (name: _: users.${name}.reason or "regular service requested")
    (removeAttrs all (lib.attrNames native));
  homes = map (u: u.manifest) (lib.attrValues native);
  # The entries whose text no one has compared with the helper, for the tests.
  unreviewed = lib.mapAttrs (_: u: lib.filterAttrs (entry: _: !u.texts.known entry) u.texts.digests) users;
  services = lib.mkMerge (map (u: u.services) (lib.attrValues native));
}
