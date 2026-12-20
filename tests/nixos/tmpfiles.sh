#!/usr/bin/env bash
# Run from the repository root. Exercise the actual generation builder and
# the installed unit drop-ins, including a typo in the exception list.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() {
    nix build --no-link --print-out-paths --impure --expr '
        let flake = builtins.getFlake (toString ./.);
        in (flake.lib.nixos {
          system = builtins.currentSystem;
          target = "aarch64-linux";
          modules = [
            ./nixos/configuration.nix ./nixos/epitaph.nix ./nixos/compiled-tests.nix
            {
              environment.etc."tmpfiles.d/deferred.conf".text =
                "d /run/deferred\nf~ /run/deferred/data - - - - QQ==\n";
              boot.epitaph.compiled.runtimeTmpfiles = [ '"$1"' ];
            }
          ];
        }).config.system.build.toplevel'
}

reject() {
    if build "$1" > "$work/log" 2>&1 || ! grep -F "$2" "$work/log"; then
        cat "$work/log"
        exit 1
    fi
}

reject '' 'deferred.conf:2:'
reject '"missing.conf"' 'no such configuration file'
system=$(build '"deferred.conf"')
if grep -q /run/deferred "$system/epitaph-activation"; then
    exit 1
fi
for suffix in '' -dev -dev-early; do
    grep -h '^ExecStart=.*/systemd-tmpfiles .* deferred.conf$' \
        "$system/etc/systemd/system/systemd-tmpfiles-setup$suffix.service.d/"*.conf
done
