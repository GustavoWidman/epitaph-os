# Reapply the running configuration without replacing any running service.
set -eu
export LC_ALL=C
export PATH=/run/current-system/sw/bin:$PATH
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

# nixpkgs marks local-fs.target and remote-fs.target X-StopOnReconfiguration=true.
# The switch also starts new units, including sysinit-reactivation.target.
active() {
    systemctl show '*' -p Id,InvocationID,ActiveState > "$dir/show"
    awk -F= '
        /^Id=/ { name = $2 }
        /^ActiveState=/ { state = $2 }
        /^InvocationID=/ { id = $2 }
        !NF { emit() }
        END { emit() }
        function emit() {
            if (state == "active" && name != "local-fs.target" && name != "remote-fs.target")
                print name, id
            name = state = id = ""
        }
    ' "$dir/show" > "$dir/active"
    sort "$dir/active"
}

active > "$dir/before"
grep -q '^nginx.service ' "$dir/before"
/run/current-system/bin/switch-to-configuration test
active > "$dir/after"
changed=$(comm -23 "$dir/before" "$dir/after")
[ -z "$changed" ] || { echo "Missing or restarted units:"; echo "$changed"; exit 1; }
failed=$(systemctl --failed --no-legend --plain)
[ -z "$failed" ] || { echo "$failed"; exit 1; }
