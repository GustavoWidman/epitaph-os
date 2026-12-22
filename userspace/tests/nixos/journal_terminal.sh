# TTYPath= in journald.conf has the journal forwarded to that terminal, also
# after a login hung it up.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
if [ ! -e /dev/tty9 ]; then
    echo "no virtual consoles"
    exit 77
fi
settings=/run/systemd/journald.conf.d/terminal.conf
tag=t$$
writer() { journalctl --writer-state | sed -n 's/^pid=\([0-9]*\) ready=1 .*/\1/p'; }
is_new() { new=$(writer) && [ -n "$new" ] && [ "$new" != "$old" ]; }
# Has the settings read anew.
restart() {
    if [ "$(cat /proc/1/comm)" = systemd ]; then
        systemctl restart systemd-journald.service
        return
    fi
    journalctl --sync
    old=$(writer)
    kill -KILL "$old"
    await is_new
    # Fails if lines came since the last one and went with the writer, which
    # the next test that waits for the journal would hear of otherwise.
    said=$(journalctl --sync 2>&1) || echo "journalctl --sync failed: $said" >&2
}
# What the terminal shows, by its lines.
screen() { fold -w "$(stty size < /dev/tty9 | cut -d ' ' -f 2)" /dev/vcs9; }
await() {
    for i in $(seq 200); do
        if "$@"; then return; fi
        sleep 0.05
    done
    echo "$* never held"
    screen
    exit 1
}
say() { printf '%s\n' "$1" | systemd-cat -t "$tag" -p "${2:-info}"; }
shows() { screen | grep -Eq "^(\[ *[0-9]+\.[0-9]{6}\] )?$tag\[[0-9]+\]: $1 *$"; }
end() {
    rm -f "$settings"
    restart
}
trap end EXIT
mkdir -p "${settings%/*}"
printf '[Journal]\nForwardToConsole=yes\nTTYPath=/dev/tty9\n' > "$settings"
restart
say first
say hidden debug
say second
await shows second
shows first
if shows hidden; then
    echo "a message above MaxLevelConsole= was forwarded"
    exit 1
fi
systemd-run --quiet --wait -p TTYPath=/dev/tty9 -p TTYVHangup=yes -p StandardInput=tty true
say third
await shows third
