#!/usr/bin/env bash
# Exercise strict compilation and the packaged service's runtime fallback.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() {
    nix build --builders '' --no-link --print-out-paths --impure --expr '
        let flake = builtins.getFlake (toString ./.);
        in (flake.lib.nixos {
          system = builtins.currentSystem;
          target = "aarch64-linux";
          modules = [
            ./nixos/configuration.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix
            {
              boot.epitaph.compiled.strict = true;
              environment.etc."sysctl.d/deferred.conf".text =
                "kernel.sysrq=1\nunsupported line\n";
              boot.epitaph.compiled.runtimeSysctl = [ '"$1"' ];
            }
          ];
        }).config.system.build.epitaphActivation'
}

reject() {
    if build "$1" > "$work/log" 2>&1 || ! grep -F "$2" "$work/log"; then
        cat "$work/log"
        exit 1
    fi
}

reject '' 'deferred.conf:2:'
reject '"deferred.conf" "missing.conf"' 'no such configuration file'
manifest=$(build '"deferred.conf"')
grep -q '"sysctl":null' "$manifest"
