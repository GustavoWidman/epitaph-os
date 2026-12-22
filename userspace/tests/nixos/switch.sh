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

# SSH can return before logind closes its session. Once the scopes are
# gone, terminate the users instead of waiting out UserStopDelaySec.
deadline=$(($(date +%s) + 6))
wait_for_exit() {
    while :; do
        systemctl list-units --state=active --plain --no-legend "$@" > "$dir/remaining"
        [ -s "$dir/remaining" ] || return 0
        if [ "$(date +%s)" -ge "$deadline" ]; then
            loginctl list-sessions
            systemctl list-units --all 'session-*.scope' 'user*.service' 'run-user-*.mount'
            exit 1
        fi
        sleep 0.1
    done
}

wait_for_exit 'session-*.scope'
systemctl list-units --state=active --plain --no-legend 'user@*.service' > "$dir/users"
while read -r unit _; do
    uid=${unit#user@}
    loginctl terminate-user "${uid%.service}"
done < "$dir/users"
wait_for_exit 'session-*.scope' 'user@*.service' 'user-runtime-dir@*.service' 'run-user-*.mount'

# Earlier tests activate these daemons over D-Bus. Stop them synchronously
# so that an idle exit during the switch cannot look like a restart.
for unit in systemd-hostnamed.service systemd-localed.service systemd-timedated.service \
    systemd-machined.service; do
    if systemctl is-active --quiet "$unit"; then
        systemctl stop "$unit"
        [ "$(systemctl show "$unit" -p ActiveState --value)" = inactive ]
    fi
done
active > "$dir/before"
grep -q '^nginx.service ' "$dir/before"
secrets=$(readlink /run/agenix)
# The manager is the one of this configuration, so it goes on.
planned=$(/run/current-system/bin/switch-to-configuration dry-activate 2>&1)
case $planned in *"would restart systemd"*) echo "$planned"; exit 1 ;; esac
/run/current-system/bin/switch-to-configuration test
# agenix's own activation snippets move on from the generation of the boot.
test "$(readlink /run/agenix)" = "/run/agenix.d/$((${secrets##*/} + 1))"
test ! -e "$secrets"
test "$(grep -c ' /run/agenix\.d ' /proc/mounts)" = 1
test "$(stat -c '%a:%U:%G' /run/agenix/owned)" = 440:agenix-owner:agenix-test
test "$(cat /var/lib/agenix-test/linked)" = "linked secret"
active > "$dir/after"
changed=$(comm -23 "$dir/before" "$dir/after")
[ -z "$changed" ] || { echo "Missing or restarted units:"; echo "$changed"; exit 1; }
failed=$(systemctl --failed --no-legend --plain)
[ -z "$failed" ] || { echo "$failed"; exit 1; }
