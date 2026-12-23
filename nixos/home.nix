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
      # Reconstruct the exact strings, including generated store paths,
      # against this user's options, independently of merged overrides.
      original = file: (import (modules + "/${file}")) {
        config = user;
        lib = hmLib;
        inherit pkgs;
      };
      expected = (original "files.nix").config.home.activation
        // (original "home-environment.nix").config.home.activation
        // (original "systemd.nix").config.content.home.activation
        // (builtins.head (original "programs/bat.nix").config.content.contents).home.activation;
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

      # A new upstream implementation also needs review. Include the code
      # behind the generated bash commands, not just their callers.
      sources = {
        "files.nix" = "182e11c4af8b0761018defd795a36b12a7a8f51e7425927ac8947940ab5da865";
        "files/check-link-targets.sh" = "0757ee54c270921836021b8348f2b5e38d3340eb2af1675df3ebedbe0846ad38";
        "lib-bash/activation-init.sh" = "8d9bca36e1191f13e19b2aa921f31d04da2ae6d4afcd1fdebaf1d2c68c951b41";
        "home-environment.nix" = "84430fc1291a2800c77047173c93eb0c047934a20ba03b00197312c6f1b3af1d";
        "programs/bat.nix" = "d8244e9c83aacfb94c4ffdb1f3f2f1c85b885a9b3aecef0d15abb60b846c9ba8";
        "systemd.nix" = "a5df03c7e35096ba71251c9a1fea8af68cf3e5da5b9f6f5c2df9b2b17a580801";
      };
      check = entry: source: assertion: {
        inherit assertion entry;
        message = "Unsupported Home Manager activation for '${name}': '${entry}' in ${source}. "
          + (if expected ? ${entry} then "Add " else
            "Add '${entry}' to boot.epitaph.compiled.homeAfterBoot to run it after boot, or add ")
          + "'${name}' to boot.epitaph.compiled.homeManagerServices to keep the regular service.";
      };
      definitions = entry: lib.filter (d: d.value ? ${entry}) opts.home.activation.definitionsWithLocations;
      checks = conflicts ++ lib.mapAttrsToList (entry: value:
        if builtins.elem entry cfg.homeAfterBoot then {
          assertion = !(expected ? ${entry});
          message = "Home Manager activation for '${name}': boot.epitaph.compiled.homeAfterBoot "
            + "cannot defer compiled entry '${entry}'.";
        } else check entry (lib.concatMapStringsSep ", " (d: d.file) (definitions entry))
          (expected ? ${entry} && value.data == expected.${entry}.data)
      ) activation ++ lib.mapAttrsToList (file: digest:
        let
          source = modules + "/${file}";
          entry = {
            "files/check-link-targets.sh" = "checkLinkTargets";
            "files.nix" = "linkGeneration";
            "home-environment.nix" = "writeBoundary";
            "lib-bash/activation-init.sh" = "installPackages";
            "programs/bat.nix" = "batCache";
            "systemd.nix" = "reloadSystemd";
          }.${file};
        in check entry source (!(activation ? ${entry}) || builtins.hashFile "sha256" source == digest)
      ) sources ++ [
        (check "installPackages" "home-manager.useUserPackages" hm.useUserPackages)
        (removeAttrs (check "linkGeneration" "home.homeDirectory" (home.homeDirectory == account.home
          && home.username == account.name && account.enable && !hm.startAsUserService)) [ "entry" ])
        (check "linkGeneration" "home.fileActivator" (home.fileActivator == "legacy"
          && home.activationGenerateGcRoot
          && hm.backupCommand == null && home.backupCommand == null))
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
        if !(expected ? ${entry}) then "unknown"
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
      hook = f: {
        target = "${account.home}/${f.target}";
        source = toString (user.lib.file.sourceStorePath f);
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
        extension = if hm.backupFileExtension != null then hm.backupFileExtension else home.backupFileExtension;
        overwrite = hm.overwriteBackup || home.overwriteBackup;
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
      inherit checks;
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
  services = lib.mkMerge (map (u: u.services) (lib.attrValues native));
}
