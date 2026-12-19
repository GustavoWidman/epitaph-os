# Without a login, lingering alone keeps the user manager alive.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
unit=user@1000.service

wait_state() {
    tries=0
    while [ "$(systemctl show "$unit" -p ActiveState --value)" != "$1" ]; do
        tries=$((tries + 1))
        if [ "$tries" -ge 80 ]; then
            systemctl status "$unit" --no-pager || true
            journalctl -b -u systemd-logind -u "$unit" -n 20
            exit 1
        fi
        sleep 0.1
    done
}

[ ! -e /run/user/1000 ]
loginctl enable-linger visitor
trap 'loginctl disable-linger visitor' EXIT
wait_state active
[ "$(loginctl show-user visitor -p Linger --value)" = yes ]
[ "$(stat -c '%U %a' /run/user/1000)" = "visitor 700" ]
# Opening a PAM session here would keep the manager running after disable-linger.
state=$(setpriv --reuid visitor --regid users --clear-groups env XDG_RUNTIME_DIR=/run/user/1000 \
    systemctl --user is-system-running --wait) || { echo "$state"; journalctl -b -u "$unit" -n 30; exit 1; }
[ "$state" = running ]
loginctl disable-linger visitor
trap - EXIT
wait_state inactive
