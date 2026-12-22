# Use the very same rules as nftables.service. At boot there is no
# previous generation to clean up. Save this one's deletions for the
# service to use on the first reload or stop.
{ config, extendModules, lib, modulesPath, pkgs, ... }:
let
  cfg = config.networking.firewall;
  compiled = config.boot.epitaph.compiled;
  # Firewall modules themselves inspect nftables.enable before defining
  # extraCommands. Probe their nftables configuration independently so
  # the default does not depend on its own value.
  probe = (extendModules {
    modules = [ {
      boot.epitaph.compiled.strict = lib.mkForce true;
      networking.nftables.enable = lib.mkForce true;
    } ];
  }).config.networking.firewall;
  service = config.systemd.services.nftables.serviceConfig;
  rules = builtins.elemAt service.ExecStart 1;
  nft = config.networking.nftables;
  # Check the original definitions before adding lifecycle commands.
  # Evaluating the merged commands here would depend on stage2 itself.
  unguarded = extendModules {
    modules = [ {
      boot.epitaph.compiled.stage2 = lib.mkForce false;
      boot.epitaph.compiled.iptables = lib.mkForce false;
    } ];
  };
  definitions = option: name: map (d: d.file)
    (lib.modules.mergeDefinitions (option.loc ++ [ name ]) option.type.nestedTypes.elemType
      (lib.concatMap (d: lib.optional (d.value ? ${name}) {
        inherit (d) file;
        value = d.value.${name};
      }) option.definitionsWithLocations)).defsFinal;
  unit = unguarded.config.systemd.services.firewall;
  commands = unit.serviceConfig;
  stock = definitions unguarded.options.systemd.services "firewall"
      == [ "${modulesPath}/services/networking/firewall-iptables.nix" ]
    && definitions unguarded.options.systemd.units "firewall.service"
      == [ "${modulesPath}/system/boot/systemd.nix" ]
    && unit.enable && unit.wantedBy == [ "sysinit.target" ]
    && unit.unitConfig.DefaultDependencies == false
    && commands.Type == "oneshot" && commands.RemainAfterExit
    && lib.all (key: builtins.isString (commands.${key} or null))
      [ "ExecStart" "ExecReload" "ExecStop" ];
  iptables = compiled.iptables;
  supported = !compiled.strict && !nft.enable && cfg.enable && cfg.backend == "iptables"
    && cfg.package.outPath == pkgs.iptables.outPath
    && !(builtins.elem "--disable-nftables" (cfg.package.configureFlags or [ ]))
    && stock;
  # The commands name nothing but nft and these rules. A switch reloads the
  # firewall when its unit changes, which should only follow from a rule.
  nftables = "${pkgs.nftables}/bin/nft";
  protect = "${nftables} -f ${fallback}";
  release = "${nftables} delete table inet epitaph-fallback";
  fallback = pkgs.writeText "epitaph-fallback.nft" ''
    table inet epitaph-fallback
    delete table inet epitaph-fallback
    table inet epitaph-fallback {
      chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state established,related accept
      }
      chain forward {
        type filter hook forward priority filter; policy drop;
      }
    }
  '';
  firewall = pkgs.runCommandLocal "epitaph-firewall" { } ''
    mkdir "$out"
    ln -s ${nftables} "$out/nft"
    ${lib.optionalString (!iptables) ''
      # Both includes are private to the NixOS module. Check the preamble
      # before removing the runtime include, leaving user rules untouched.
      head -n 5 ${rules} > header
      grep -Fx '#! ${pkgs.nftables}/bin/nft -f' header
      test "$(sed -n '3p' header)" = 'include "/run/nftables/deletions.nft"'
      deletions=$(sed -n '5s|^include "\(/nix/store/[^/]*-nftables-deletions\)"$|\1|p' header)
      cp "$deletions" "$out/deletions.nft"
      sed '3d' ${rules} > "$out/ruleset.nft"
    ''}
    cp ${fallback} "$out/fallback.nft"
    ${lib.optionalString nft.checkRuleset ''
      export NIX_REDIRECTS=${lib.escapeShellArg (lib.concatStringsSep ":"
        (lib.mapAttrsToList (n: v: "${n}=${v}") nft.checkRulesetRedirects))}
      LD_PRELOAD="${pkgs.buildPackages.libredirect}/lib/libredirect.so ${pkgs.buildPackages.lklWithFirewall.lib}/lib/liblkl-hijack.so" \
        ${pkgs.buildPackages.nftables}/bin/nft --check --file "$out/fallback.nft"
    ''}
  '';
in
{
  options.boot.epitaph.compiled.iptables = lib.mkOption {
    internal = true;
    type = lib.types.bool;
    default = false;
    description = "Whether the stock iptables service can protect a direct boot.";
  };

  config = lib.mkIf compiled.enable {
    boot.epitaph.compiled.iptables = lib.mkDefault supported;
    networking.nftables = {
      enable = lib.mkDefault (compiled.strict || (probe.extraCommands == "" && probe.extraStopCommands == ""));
      # nixpkgs checks the file with nft and the Linux Kernel Library.
      checkRuleset = lib.mkDefault pkgs.stdenv.buildPlatform.isLinux;
    };
    assertions = lib.optionals compiled.strict (map (name: {
      assertion = cfg.${name} == "";
      message = "Compiled activation cannot run networking.firewall.${name}. Use networking.firewall.extraInputRules, extraForwardRules, extraReversePathFilterRules or networking.nftables.tables instead.";
    }) [ "extraCommands" "extraStopCommands" ]);

    system.build.epitaphFirewall = lib.mkIf (!compiled.stage2) firewall;
    system.systemBuilderCommands = lib.mkIf (!compiled.stage2) ''
      ln -s ${firewall} "$out/epitaph-firewall"
    '';
    systemd.services.nftables = lib.mkIf (!compiled.stage2 && nft.enable) {
      wantedBy = lib.mkForce [ ];
    };

    # Start and reload can remove the previous rules, even on failure.
    # The manager stops a command list at the first error. A switch
    # reloads a changed service, but stops one that is going away.
    systemd.services.firewall = lib.mkIf (!compiled.stage2 && iptables) {
      serviceConfig = lib.mkMerge [
        {
          ExecStartPre = [ protect ];
          ExecStartPost = [ release ];
          # Stop should open the machine even after a failed reload. Add
          # and delete in one batch so a missing table is also a success.
          ExecStop = lib.mkAfter [
            ''${nftables} "add table inet epitaph-fallback; delete table inet epitaph-fallback"''
          ];
          ExecReload = lib.mkBefore [ protect ];
        }
        { ExecReload = lib.mkAfter [ release ]; }
      ];
    };
  };
}
