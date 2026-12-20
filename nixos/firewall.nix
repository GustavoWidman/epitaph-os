# Use the very same rules as nftables.service. At boot there is no
# previous generation to clean up. Save this one's deletions for the
# service to use on the first reload or stop.
{ config, extendModules, lib, pkgs, ... }:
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
  firewall = pkgs.runCommandLocal "epitaph-firewall" { } ''
    mkdir "$out"
    ln -s ${pkgs.nftables}/bin/nft "$out/nft"
    # Both includes are private to the NixOS module. Check the preamble
    # before removing the runtime include, leaving user rules untouched.
    head -n 5 ${rules} > header
    grep -Fx '#! ${pkgs.nftables}/bin/nft -f' header
    test "$(sed -n '3p' header)" = 'include "/run/nftables/deletions.nft"'
    deletions=$(sed -n '5s|^include "\(/nix/store/[^/]*-nftables-deletions\)"$|\1|p' header)
    cp "$deletions" "$out/deletions.nft"
    sed '3d' ${rules} > "$out/ruleset.nft"
    cat > "$out/fallback.nft" <<'EOF'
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
    EOF
    ${lib.optionalString nft.checkRuleset ''
      export NIX_REDIRECTS=${lib.escapeShellArg (lib.concatStringsSep ":"
        (lib.mapAttrsToList (n: v: "${n}=${v}") nft.checkRulesetRedirects))}
      LD_PRELOAD="${pkgs.buildPackages.libredirect}/lib/libredirect.so ${pkgs.buildPackages.lklWithFirewall.lib}/lib/liblkl-hijack.so" \
        ${pkgs.buildPackages.nftables}/bin/nft --check --file "$out/fallback.nft"
    ''}
  '';
in
{
  config = lib.mkIf compiled.enable {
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
    systemd.services.nftables.wantedBy = lib.mkIf (!compiled.stage2) (lib.mkForce [ ]);
  };
}
