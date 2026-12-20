# Exercise kernel delivery, the activated handler and both storage modes.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
pattern=$(cat /proc/sys/kernel/core_pattern)
echo "$pattern"
case "$pattern" in '|/'*systemd-coredump*|@@/run/systemd/coredumpd/kernel) ;; *) exit 1 ;; esac
config=/run/systemd/coredump.conf.d/99-journal-test.conf
reload_handler() {
    case "$pattern" in @@*) systemctl reload systemd-coredumpd.service ;; esac
}
trap 'rm -f "$config"; reload_handler' EXIT
for storage in external journal; do
    if [ "$storage" = journal ]; then
        mkdir -p /run/systemd/coredump.conf.d
        printf '[Coredump]\nStorage=journal\n' > "$config"
        reload_handler
    fi
    # Keep the inline sample small. Include registers and ELF headers
    # without copying the process heap and stack into the datagram.
    sh -ec '
        ulimit -c unlimited
        if [ "$1" = journal ]; then echo 0x10 > /proc/self/coredump_filter; fi
        exec sleep 60
    ' sh "$storage" &
    crashed=$!
    sleep 0.1
    kill -SEGV "$crashed"
    wait "$crashed" || test "$?" = 139
    for _ in $(seq 50); do
        said=$(coredumpctl info "$crashed" --no-pager 2>&1) && break
        sleep 0.1
    done
    echo "$said"
    if ! echo "$said" | grep -q 'PID:'; then
        journalctl -b -u systemd-coredumpd.service -n 10 --no-pager
        if [ -x /etc/epitaph/journalctl ]; then journalctl --writer-state; fi
        exit 1
    fi
    echo "$said" | grep -q 'Signal: 11 (SEGV)'
    echo "$said" | grep -q 'Stack trace of thread'
    if [ "$storage" = external ]; then echo "$said" | grep -q 'Storage: .*(present)'; fi
    out=/tmp/core-$crashed
    coredumpctl dump "$crashed" --no-pager --output="$out.before" >/dev/null
    wc -c "$out.before"
    journalctl --sync
    journalctl --rotate
    coredumpctl list "$crashed" --no-pager | grep -w "$crashed"
    match() {
        journalctl MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1 "COREDUMP_PID=$crashed" -o cat --output-fields="$1"
    }
    test "$(match COREDUMP_SIGNAL)" = 11
    # The signal went to the only thread. With the socket protocol the
    # handler finds it by PF_DUMPCORE in /proc/PID/task/TID/stat.
    test "$(match COREDUMP_TID)" = "$crashed"
    coredumpctl dump "$crashed" --no-pager --output="$out" >/dev/null 2>&1
    cmp "$out.before" "$out"
    test "$(od -An -c -N4 "$out" | tr -d ' ')" = '177ELF'
    if [ "$storage" = external ]; then
        file=$(match COREDUMP_FILENAME)
        case "$file" in /var/lib/systemd/coredump/core.*) rm "$file" ;; *) exit 1 ;; esac
        coredumpctl info "$crashed" --no-pager | grep -q '(missing)'
        if coredumpctl dump "$crashed" --output="$out.missing"; then exit 1; fi
    else
        test -z "$(match COREDUMP_FILENAME)"
    fi
done

journal=$(journalctl -b --no-pager) || exit 1
if printf '%s\n' "$journal" | grep -F 'Failed to get crashing TID'; then
    exit 1
fi
