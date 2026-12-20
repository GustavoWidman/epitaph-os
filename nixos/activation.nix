# The inputs to stage 2, with names and paths resolved while building the
# generation. The manager never runs the activation script at boot.
{ config, lib, modulesPath, options, pkgs, utils, ... }:
let
  cfg = config.boot.epitaph.compiled;
  home = import ./home.nix { inherit config options lib pkgs utils; };
  users = lib.filter (u: u.enable) (lib.attrValues config.users.users);
  groups = lib.attrValues config.users.groups;
  scripts = removeAttrs config.system.activationScripts [ "script" ];

  # Check the defining module too. An addition to a familiar snippet is
  # just as much new code as a snippet with a new name. agenix comes from
  # outside nixpkgs: its snippets count when the module that declares its
  # options defines them.
  known = lib.mapAttrs (_: file: [ "${modulesPath}/${file}" ]) ({
    binsh = "config/shells-environment.nix";
    users = "config/users-groups.nix";
    groups = "config/users-groups.nix";
    hashes = "config/users-groups.nix";
    etc = "system/etc/etc-activation.nix";
    modprobe = "system/boot/modprobe.nix";
    udevd = "services/hardware/udev.nix";
  } // lib.genAttrs [ "specialfs" "stdio" "var" "usrbinenv" ]
    (_: "system/activation/activation-script.nix"))
  // lib.optionalAttrs (options ? age.secrets)
    (lib.genAttrs [ "agenixNewGeneration" "agenixInstall" "agenixChown" "agenix" ]
      (_: options.age.secrets.declarations));
  compiled = lib.attrNames (builtins.intersectAttrs known scripts);
  additional = removeAttrs scripts compiled;
  hasCode = text: builtins.match "[[:space:]]*" text == null;
  textOf = s: if builtins.isString s then s else s.text;
  anchors = lib.filterAttrs (_: s: !hasCode (textOf s)) additional;

  # Use the definitions left after NixOS applies conditions and priorities.
  # A plain string defines the snippet itself, with no text suboption.
  opt = options.system.activationScripts;
  fields = name: opt.valueMeta.attrs.${name}.configuration.options or { };
  textDefinitions = name: (fields name).text.definitionsWithLocations or
    (lib.modules.mergeDefinitions (opt.loc ++ [ name ]) opt.type.nestedTypes.elemType
      (lib.concatMap (d: lib.optional (d.value ? ${name}) {
        inherit (d) file;
        value = d.value.${name};
      }) opt.definitionsWithLocations)).defsFinal;

  # Resolve each list separately so the edge keeps its source file.
  edges = name:
    let deps = (fields name).deps or null;
    in lib.concatMap (d:
      map (key: { inherit key; inherit (d) file; })
        (lib.filter (dep: additional ? ${dep}) (deps.type.merge deps.loc [ d ]))
    ) (deps.definitionsWithLocations or [ ]);

  # Follow only anchors. Stop at other compiled steps (checked separately)
  # and at the first additional snippet that needs to run.
  prerequisites = name: lib.filter (edge: !(anchors ? ${edge.key})) (builtins.genericClosure {
    startSet = edges name;
    operator = edge: lib.optionals (anchors ? ${edge.key}) (edges edge.key);
  });
  conflicts = lib.concatMap (name: map (edge: edge // { inherit name; })
    (prerequisites name)) compiled;

  # The user activation builder shares NixOS's snippet wrappers and ERR
  # trap without updating /run/current-system. It visits names in lexical
  # order, so give each snippet its predecessor in the requested closure.
  deferred = lib.genAttrs cfg.afterBoot (name: {
    text = name;
    deps = lib.intersectLists cfg.afterBoot (map (edge: edge.key) (prerequisites name));
  });
  order = lib.textClosureList deferred cfg.afterBoot;
  ordered = lib.zipListsWith (name: previous: lib.nameValuePair name {
    text = if anchors ? ${name} then "" else textOf scripts.${name};
    deps = lib.optional (previous != null) previous;
  }) order ([ null ] ++ order);
  afterBootScript = (options.system.userActivationScripts.apply (lib.listToAttrs ordered)).script;

  # Owners and groups are names or numbers, as chown takes them.
  ids = kind: attrs: name: if builtins.match "[0-9]+" name != null then lib.toIntBase10 name
    else attrs.${name}.${kind} or null;
  age = config.age;
  secrets = map (s: {
    inherit (s) name path symlink mode;
    file = "${s.file}";
    uid = ids "uid" config.users.users s.owner;
    gid = ids "gid" config.users.groups s.group;
    inherit (s) owner group;
  }) (lib.filter (s: s.enable) (lib.attrValues age.secrets));
  agenix = scripts ? agenixInstall;
  # The same choice as agenix's own mount command.
  ageTmpfs = !(config.boot.isContainer or false)
    && lib.versionAtLeast config.boot.kernelPackages.kernel.version "6.4.0";

  security = config.security;
  # boot.tmp.useTmpfs supplies tmp.mount directly. As with an fstab
  # mount, create the scratch tree on its final filesystem.
  tmpUnit = lib.findFirst (m: m.enable && m.where == "/tmp") null config.systemd.mounts;
  tmp = if tmpUnit == null then config.fileSystems."/tmp" or null else {
    device = tmpUnit.what;
    mountPoint = tmpUnit.where;
    fsType = tmpUnit.mountConfig.Type or "";
    options = lib.splitString "," (tmpUnit.mountConfig.Options or "");
    depends = [ ];
  };
  early = lib.attrValues config.boot.specialFileSystems ++ lib.optional
    (tmp != null && tmp.fsType == "tmpfs" && !(builtins.elem "noauto" tmp.options)
      && !(config.boot.specialFileSystems ? "/tmp")) tmp;
  mounts = lib.toposort utils.fsBefore early;
  inputs = {
    inherit (home) homes;
    users = map (u: {
      inherit (u) name uid group home homeMode createHome description expires
        hashedPassword hashedPasswordFile password autoSubUidGidRange subUidRanges subGidRanges;
      shell = utils.toShellPath u.shell;
    }) users;
    inherit groups;
    inherit (cfg) runtimeTmpfiles runtimeSysctl;
    vendorSysctl = "${config.systemd.package}/lib/sysctl.d";
    sysctl = "${config.systemd.package}/lib/systemd/systemd-sysctl";
    vendorTmpfiles = "${pkgs.systemd}/lib/tmpfiles.d";
    architecture = if pkgs.stdenv.hostPlatform.isAarch64 then "arm64" else "x86-64";
    capabilities = "${pkgs.linuxHeaders}/include/linux/capability.h";
    etc = "${config.system.build.etc}/etc";
    sh = if config.environment.createBinSh then config.environment.binsh else null;
    env = if config.environment.createUsrBinEnv then config.environment.usrbinenv else null;
    modprobe = if scripts ? modprobe then "${pkgs.kmod}/bin/modprobe" else null;
    firmware = if scripts ? udevd then "${config.hardware.firmware}/lib/firmware" else null;
    store = config.boot.nixStoreMountOpts;
    agenix = if !agenix then null else {
      mount = {
        device = "none";
        mountPoint = age.secretsMountPoint;
        fsType = if ageTmpfs then "tmpfs" else "ramfs";
        options = [ "nodev" "nosuid" "mode=0751" ] ++ lib.optional ageTmpfs "noswap";
      };
      age = age.ageBin;
      identities = map toString age.identityPaths;
      secretsDir = toString age.secretsDir;
      locale = config.i18n.defaultLocale or "C";
      keys = config.users.groups.keys.gid;
      secrets = map (s: removeAttrs s [ "owner" "group" ]) secrets;
      createIdentities = cfg.agenix.createIdentities;
    };
    mountPoints = map (fs: fs.mountPoint) (lib.attrValues config.fileSystems)
      ++ map (m: m.where) config.systemd.mounts;
    mounts = map (fs: {
      inherit (fs) device mountPoint fsType options;
    }) mounts.result;
    wrappers = lib.optionalAttrs security.enableWrappers {
      inherit (security) wrapperDir wrapperDirSize;
      programs = lib.filter (w: w.enable) (lib.attrValues security.wrappers);
      # The wrapper ELF is private to the NixOS module. Recover its store
      # path from the generated copy command, checking every program.
      script = config.systemd.services.suid-sgid-wrappers.script;
    };
  };
  # Retain the upstream unit ordering and its two create-only device
  # passes. The real systemd tool can interpret rules outside our subset.
  residual = flags: lib.mkIf (cfg.runtimeTmpfiles != [ ]) {
    serviceConfig.ExecStart = [
      ""
      "${pkgs.systemd}/bin/systemd-tmpfiles ${flags} ${lib.concatStringsSep " " cfg.runtimeTmpfiles}"
    ];
  };
  manifest = pkgs.runCommandLocal "epitaph-activation" {
    nativeBuildInputs = with pkgs.buildPackages; [ python3 coreutils openssl ];
    spec = pkgs.writeText "activation.json" (builtins.toJSON inputs);
  } ''
    mkdir nixos
    cp ${./sysctl.py} nixos/sysctl.py
    cp ${./tmpfiles.py} nixos/tmpfiles.py
    cp ${./activation.py} nixos/activation.py
    cp ${../tests/nixos/test_tmpfiles.py} test_tmpfiles.py
    cp ${./agenix.py} nixos/agenix.py
    cp ${../tests/nixos/test_sysctl.py} test_sysctl.py
    cp ${../tests/nixos/test_agenix.py} test_agenix.py
    PYTHONPATH=nixos python3 -m unittest test_tmpfiles test_sysctl test_agenix
    python3 nixos/activation.py "$spec" "$out"
  '';
in
{
  options.boot.epitaph.compiled = {
    enable = lib.mkEnableOption "booting directly into the manager with compiled activation";
    homeAfterBoot = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional Home Manager entries to run as each user after multi-user.target.";
    };
    homeManagerServices = lib.mkOption {
      type = lib.types.either (lib.types.enum [ "all" ]) (lib.types.listOf lib.types.str);
      default = [ ];
      description = "Home Manager users to activate with their regular service, or all.";
    };
    runtimeSysctl = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[a-zA-Z0-9_.][a-zA-Z0-9_.+-]*[.]conf");
      default = [ ];
      description = "Sysctl files to leave uncompiled. Any exception runs systemd-sysctl on the full set at boot.";
    };
    runtimeTmpfiles = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[a-zA-Z0-9_.][a-zA-Z0-9_.+-]*[.]conf");
      default = [ ];
      description = "Names of tmpfiles.d files for systemd-tmpfiles to process at boot.";
    };
    afterBoot = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional activation snippets to run once after multi-user.target.";
    };
    agenix.createIdentities = lib.mkOption {
      type = lib.types.listOf (lib.types.submodule ({ config, ... }: {
        options = {
          path = lib.mkOption {
            type = lib.types.strMatching "/.+";
            description = "The identity file, which must also be in age.identityPaths.";
          };
          publicKey = lib.mkOption {
            type = lib.types.strMatching "/.+";
            default = "${config.path}.pub";
            defaultText = lib.literalExpression ''"''${path}.pub"'';
            description = "The file that holds the identity's recipient.";
          };
        };
      }));
      default = [ ];
      description = ''
        Post-quantum age identities that the machine makes for itself at
        boot, before agenix decrypts, when they are missing or empty, as
        `age-keygen -pq` would. The recipient goes to the public key file.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = home.assertions ++ [
      {
        assertion = !config.users.mutableUsers;
        message = "Compiled activation requires users.mutableUsers = false.";
      }
      {
        assertion = !config.system.etc.overlay.enable && !config.systemd.sysusers.enable
          && !config.services.userborn.enable;
        message = "Compiled activation manages /etc and users directly. Disable the /etc overlay, sysusers and userborn.";
      }
      {
        assertion = config.boot.postBootCommands == "" && !(config.networking.resolvconf.enable
          && config.networking.useHostResolvConf);
        message = "Compiled activation does not support boot.postBootCommands or networking.useHostResolvConf.";
      }
      {
        assertion = lib.all (opt: !(builtins.elem (builtins.head (lib.splitString "=" opt))
          [ "loop" "offset" "sizelimit" "private" "shared" "slave" "unbindable"
            "rprivate" "rshared" "rslave" "runbindable" ]))
          (config.boot.nixStoreMountOpts ++ lib.concatMap (fs: fs.options) early);
        message = "Compiled activation cannot use mount helpers or change mount propagation.";
      }
      {
        assertion = mounts ? result;
        message = "Cycle in boot.specialFileSystems.";
      }
    ] ++ map (u: {
      assertion = u.uid != null;
      message = "Compiled activation requires a fixed UID for ${u.name}.";
    }) users ++ map (g: {
      assertion = g.gid != null;
      message = "Compiled activation requires a fixed GID for ${g.name}.";
    }) groups ++ lib.concatMap (s: lib.optional (s.uid == null && !(config.users.users.${s.owner}.enable or false)) {
      assertion = false;
      message = "Compiled activation can't find the owner '${s.owner}' of agenix secret '${s.name}'. Declare the user or give a numeric ID.";
    } ++ lib.optional (s.gid == null && !(config.users.groups ? ${s.group})) {
      assertion = false;
      message = "Compiled activation can't find the group '${s.group}' of agenix secret '${s.name}'. Declare the group or give a numeric ID.";
    }) (lib.optionals agenix secrets) ++ lib.concatMap (name: map (d: {
      assertion = builtins.elem d.file known.${name} || !hasCode d.value;
      message = "${d.file} added code to compiled activation snippet '${name}'. Remove the added code or disable compiled activation.";
    }) (textDefinitions name)) compiled ++ map (edge: {
      assertion = false;
      message = "Compiled activation snippet '${edge.name}' depends on '${edge.key}' "
        + "(declared in ${edge.file}), which compiled activation can't run before it. "
        + "Drop the dependency or provide its result before activation.";
    }) conflicts ++ map (name: {
      assertion = anchors ? ${name} || builtins.elem name cfg.afterBoot
        || lib.any (edge: edge.key == name) conflicts;
      message = "Unsupported activation snippet '${name}'. To run it after boot, add it to boot.epitaph.compiled.afterBoot.";
    }) (lib.attrNames additional) ++ map (identity: {
      assertion = builtins.elem identity.path (map toString (config.age.identityPaths or [ ]));
      message = "boot.epitaph.compiled.agenix.createIdentities: ${identity.path} is not in age.identityPaths. "
        + "Add it there so that agenix decrypts with it.";
    }) cfg.agenix.createIdentities ++ map (name: {
      assertion = builtins.hasAttr name scripts && !(builtins.hasAttr name known);
      message = "afterBoot expects an additional activation snippet, got '${name}'.";
    }) cfg.afterBoot;

    system.build.epitaphActivation = manifest;
    system.systemBuilderCommands = ''
      ln -s ${manifest} "$out/epitaph-activation"
    '';
    # The two /dev services normally pull in this passive target. Their
    # completed start jobs no longer do so on a fully compiled boot.
    systemd.targets.local-fs.wants = [ "local-fs-pre.target" ];

    systemd.services = lib.mkMerge [ home.services {
      systemd-sysctl.restartTriggers = map (file: "${file.target}=${file.source}")
        (lib.filter (file: file.enable && lib.hasPrefix "sysctl.d/" file.target)
          (lib.attrValues config.environment.etc));

      systemd-tmpfiles-setup-dev-early =
        residual "--prefix=/dev --create --boot --graceful";
      systemd-tmpfiles-setup-dev =
        residual "--prefix=/dev --create --boot";
      systemd-tmpfiles-setup =
        residual "--create --remove --boot --exclude-prefix=/dev";
      suid-sgid-wrappers.enable = false;
      epitaph-after-boot = lib.mkIf (cfg.afterBoot != [ ]) {
        description = "Run additional activation snippets";
        wantedBy = [ "multi-user.target" ];
        after = [ "multi-user.target" ];
        unitConfig.DefaultDependencies = false;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };
        path = with pkgs; [ coreutils gnugrep findutils getent shadow util-linux ];
        script = ''
          source ${pkgs.writeText "lib.sh" (builtins.readFile "${modulesPath}/system/activation/lib/lib.sh")}
          systemConfig=$(readlink -f /run/current-system)
          set +e
          ${afterBootScript}
        '';
      };
    } ];
  };
}
