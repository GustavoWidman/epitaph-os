# Ends the logins that earlier tests left behind. SSH can return before logind
# closes its session, and the manager of a user goes on for UserStopDelaySec
# after the last one. A switch starts units in each manager that it finds, and
# fails if one stops meanwhile.
set -eu
export LC_ALL=C
export PATH=/run/current-system/sw/bin:$PATH

deadline=$(($(date +%s) + 20))
running() {
    systemctl list-units --state=active,activating,deactivating --plain --no-legend "$@"
}
# until_none <pattern>...: waits until no such unit runs.
until_none() {
    while :; do
        left=$(running "$@")
        [ -n "$left" ] || return 0
        if [ "$(date +%s)" -ge "$deadline" ]; then
            echo "$left"
            loginctl list-sessions
            systemctl list-units --all 'session-*.scope' 'user*.service' 'run-user-*.mount'
            exit 1
        fi
        sleep 0.1
    done
}

until_none 'session-*.scope'
running 'user@*.service' | while read -r unit _; do
    uid=${unit#user@}
    # It may have ended since.
    loginctl terminate-user "${uid%.service}" || true
done
until_none 'user@*.service' 'user-runtime-dir@*.service' 'run-user-*.mount'
