# The verbs on unit files and what is listed of them, with either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
row() { systemctl list-unit-files --no-legend "$@" | tr -s ' ' | cut -d' ' -f1,2; }
trap 'systemctl stop files-probe.socket files-probe.timer files-probe.service files-held.service
    rm -f /run/systemd/system/files-* /run/systemd/system/*.wants/files-*
    rm -f /usr/local/lib/systemd/system/files-*
    systemctl daemon-reload' EXIT

mkdir -p /run/systemd/system
cat > /run/systemd/system/files-probe.service <<'UNIT'
[Service]
ExecStart=/run/current-system/sw/bin/sleep 300
[Install]
WantedBy=multi-user.target
UNIT
printf '[Socket]\nListenStream=/run/files-probe.sock\n' > /run/systemd/system/files-probe.socket
printf '[Timer]\nOnActiveSec=1h\n' > /run/systemd/system/files-probe.timer
systemctl daemon-reload

same listed "$(row files-probe.service)" "files-probe.service disabled"
same disabled "$(systemctl is-enabled files-probe || true)" disabled
same "by type and state" "$(row --type=socket --state=static 'files-*')" "files-probe.socket static"
case $(systemctl -o json list-unit-files files-probe.service) in
'[{"unit_file":"files-probe.service","state":"disabled",'*) ;;
*) fail "list-unit-files -o json" ;;
esac
if systemctl list-unit-files 'files-none*' > /dev/null; then fail "no match succeeds"; fi

systemctl enable --runtime --now files-probe.service
same enabled "$(systemctl is-enabled files-probe)" enabled-runtime
same started "$(systemctl is-active files-probe)" active
pid=$(systemctl show -P MainPID files-probe)
systemctl try-reload-or-restart files-probe
[ "$(systemctl show -P MainPID files-probe)" != "$pid" ] || fail "not restarted"
systemctl disable --runtime --now files-probe.service
same stopped "$(systemctl is-active files-probe || true)" inactive
systemctl try-reload-or-restart files-probe
same "left down" "$(systemctl is-active files-probe || true)" inactive

systemctl mask --runtime files-other.service
same masked "$(systemctl is-enabled files-other || true)" masked-runtime
if systemctl start files-other; then fail "a masked unit starts"; fi
systemctl unmask --runtime files-other.service
[ ! -e /run/systemd/system/files-other.service ] || fail "not unmasked"

# A manager that has a unit loaded learns what was done to its files. A
# runtime mask counts only for a unit of a lower directory than /run.
mkdir -p /usr/local/lib/systemd/system
printf '[Service]\nExecStart=/run/current-system/sw/bin/sleep 300\n%s\n%s\n' \
    '[Install]' 'WantedBy=multi-user.target' \
    > /usr/local/lib/systemd/system/files-held.service
systemctl daemon-reload
systemctl start files-held
systemctl stop files-held
systemctl mask --runtime files-held.service
if systemctl start files-held; then fail "a unit masked while loaded starts"; fi
same "loaded and masked" "$(systemctl show -P LoadState files-held)" masked
systemctl unmask --runtime files-held.service
systemctl start files-held
same unmasked "$(systemctl is-active files-held)" active
wanted() {
    systemctl show -P Wants multi-user.target | tr ' ' '\n' | grep -qx files-held.service
}
if wanted; then fail "wanted before it is enabled"; fi
systemctl enable --runtime files-held.service
wanted || fail "the manager has not read what enable made"
systemctl disable --runtime files-held.service
if wanted; then fail "the manager has not read what disable removed"; fi

systemctl start files-probe.socket files-probe.timer
systemctl list-sockets --no-legend | tr -s ' ' > /tmp/sockets
grep -Fq '/run/files-probe.sock files-probe.socket files-probe.service' /tmp/sockets ||
    { cat /tmp/sockets; fail "list-sockets"; }
systemctl list-timers --no-legend files-probe.timer | grep -q 'files-probe.timer *files-probe.service' ||
    fail "list-timers"

systemctl start files-probe.service
systemctl kill --signal=TERM files-probe.service
while systemctl is-active -q files-probe.service; do
    sleep 0.1
    # systemd's child may lose a signal that comes before it is the program.
    case $(uname -r) in
    *epitaph*) ;;
    *) systemctl kill --signal=TERM files-probe.service || true ;;
    esac
done
systemctl show-environment | grep -q '^PATH=' || fail "show-environment"
case $(systemctl get-default) in
*.target) ;;
*) fail "get-default" ;;
esac

printf '[Service]\nExecStart=/run/current-system/sw/bin/false\n' \
    > /run/systemd/system/files-gone.service
systemctl daemon-reload
systemctl start files-gone
until systemctl is-failed -q files-gone; do sleep 0.1; done
rm /run/systemd/system/files-gone.service
systemctl daemon-reload
systemctl reset-failed files-gone.service
same "gone with its file" "$(systemctl list-units --all --no-legend files-gone.service)" ""
