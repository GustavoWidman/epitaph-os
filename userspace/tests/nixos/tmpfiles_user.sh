# Compare user rule search order and specifiers with systemd's tmpfiles.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
base=$(mktemp -d)
trap 'rm -rf "$base"' EXIT
for dir in config global run data; do mkdir -p "$base/$dir/user-tmpfiles.d"; done
cat > "$base/config/user-tmpfiles.d/identity.conf" <<'RULES'
f %t/identity 0600 - - - %u:%g:%U:%G:%h:%C:%D:%S:%L
RULES
echo 'f %t/shadowed' > "$base/global/user-tmpfiles.d/identity.conf"
echo 'd %C/test' > "$base/global/user-tmpfiles.d/cache.conf"
echo 'd %L/test' > "$base/run/user-tmpfiles.d/log.conf"
echo 'd %D/test' > "$base/data/user-tmpfiles.d/data.conf"
chown -R visitor:users "$base"
trial() {
    setpriv --reuid visitor --regid users --clear-groups env -i \
        HOME="$base" XDG_CONFIG_HOME="$base/config" XDG_CONFIG_DIRS="$base/global" \
        XDG_RUNTIME_DIR="$base/run" XDG_DATA_HOME="$base/data" XDG_DATA_DIRS="$base/data" \
        "$1" --user --create
    [ ! -e "$base/run/shadowed" ]
    stat -c '%u %g %a' "$base/run/identity" "$base/.cache/test" "$base/.local/state/log/test" "$base/data/test"
    cat "$base/run/identity"
    rm -rf "$base/run/identity" "$base/.cache" "$base/.local" "$base/data/test"
}
trial /etc/reference-tmpfiles > "$base/reference"
trial "$(command -v systemd-tmpfiles)" > "$base/actual"
[ "$(cat "$base/reference")" = "$(cat "$base/actual")" ] || { cat "$base/reference" "$base/actual"; exit 1; }
