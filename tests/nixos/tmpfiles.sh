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
              boot.epitaph.compiled.strict = true;
              environment.etc."tmpfiles.d/deferred.conf".text =
                "d /run/deferred\nf~ /run/deferred/data - - - - QQ==\n";
              boot.epitaph.compiled.runtimeTmpfiles = [ '"$1"' ];
              '"${2-}"'
            }
          ];
        }).config.system.build.toplevel'
}

reject() {
    if build "$1" "${3-}" > "$work/log" 2>&1 || ! grep -F "$2" "$work/log"; then
        cat "$work/log"
        exit 1
    fi
}

reject '' 'deferred.conf:2:'
reject '"missing.conf"' 'no such configuration file'
reject '"deferred.conf"' '00-data.conf:2: target /srv/data would be hidden by later mount /srv' '
    fileSystems."/srv" = { device = "/dev/vdb"; fsType = "ext4"; };
    environment.etc."tmpfiles.d/00-data.conf".text = "# state\nd /srv/data\n";
'
reject '"deferred.conf"' 'target /var/lib would be hidden by later mount /var/lib' '
    fileSystems."/var/lib" = { device = "/dev/vdb"; fsType = "ext4"; };
'
reject '"deferred.conf"' 'target /run/wrappers/bin would be hidden by later mount /run/wrappers/bin' '
    systemd.mounts = [ { what = "tmpfs"; where = "/run/wrappers/bin"; type = "tmpfs"; } ];
'
system=$(build '"deferred.conf"' 'boot.tmp = { useTmpfs = true; tmpfsSize = "35%"; };')
python3 - "$system/epitaph-activation" <<'PY'
import json
import sys

with open(sys.argv[1]) as manifest:
    next(manifest)
    plan = json.load(manifest)
tmp, = [m for m in plan["mounts"] if m["mountPoint"] == "/tmp"]
assert tmp["fsType"] == "tmpfs" and {"mode=1777", "size=35%"} <= set(tmp["options"])
assert any(r["path"] == "/tmp/.X11-unix" for r in plan["tmpfiles"]["items"])
PY
if grep -q /run/deferred "$system/epitaph-activation"; then
    exit 1
fi
for suffix in '' -dev -dev-early; do
    grep -h '^ExecStart=.*/systemd-tmpfiles .* deferred.conf$' \
        "$system/etc/systemd/system/systemd-tmpfiles-setup$suffix.service.d/"*.conf
done
