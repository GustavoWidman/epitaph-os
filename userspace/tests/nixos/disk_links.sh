# Compare both directions, including stale or dangling links left in devtmpfs.
set -eu
udevadm settle
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for node in /sys/class/block/*; do
    dev=/dev/$(basename "$node")
    names=$(udevadm info --query=symlink --path="$node")
    for name in $names; do
        case "$name" in
            disk/by-uuid/*|disk/by-label/*|disk/by-partuuid/*|disk/by-partlabel/*)
                printf '%s ../../%s\n' "$name" "$(basename "$node")"
                key=$(printf '%s' "$name" | sed 's/\\/\\x5c/g;s,/,\\x2f,g')
                owner=$(readlink "/run/udev/links/$key/b$(cat "$node/dev")")
                test "$owner" = "0:$dev"
                ;;
        esac
    done
done > "$tmp/database"
for kind in uuid label partuuid partlabel; do
    for path in /dev/disk/by-"$kind"/*; do
        test -L "$path" || continue
        printf '%s %s\n' "${path#/dev/}" "$(readlink "$path")"
    done
done > "$tmp/links"
grep -q '^disk/by-label/TESTESP ' "$tmp/database"
sort "$tmp/database" > "$tmp/expected"
sort "$tmp/links" > "$tmp/actual"
/etc/test-cmp "$tmp/expected" "$tmp/actual" || {
    cat "$tmp/expected" "$tmp/actual"
    exit 1
}
