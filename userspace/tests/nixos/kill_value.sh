# `systemctl kill --kill-value` queues a realtime signal with a value for the
# main process, with either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop valued.service || true
    rm -rf $units/valued* /run/valued*
    systemctl daemon-reload' EXIT
mkdir -p $units
cat > $units/valued.sh <<'SCRIPT'
trap 'echo had it >> /run/valued.had' RTMIN+1
echo ready > /run/valued.ready
while :; do
    /run/current-system/sw/bin/sleep 0.1
done
SCRIPT
printf '[Service]\nExecStart=/run/current-system/sw/bin/bash %s\n' "$units/valued.sh" \
    > $units/valued.service
systemctl daemon-reload
systemctl start valued.service
awaits() {
    for _ in $(seq 100); do
        eval "$1" && return 0
        sleep 0.1
    done
    fail "$2"
}
awaits '[ -e /run/valued.ready ]' "it did not start"
main=$(systemctl show -P MainPID valued.service)
strace -qq -e trace=none -o /run/valued.strace -p "$main" &
awaits '! grep -q "^TracerPid:[[:space:]]*0$" /proc/$main/status' "strace did not attach"

systemctl kill -s RTMIN+1 --kill-value=42 valued.service
awaits 'grep -q "si_int=42" /run/valued.strace' "no value: $(cat /run/valued.strace)"
grep "si_int=42" /run/valued.strace | grep -q "si_code=SI_QUEUE" ||
    fail "not queued: $(cat /run/valued.strace)"
awaits '[ -s /run/valued.had ]' "the signal did not arrive"

systemctl kill -s HUP --kill-value=1 valued.service > /tmp/valued-said 2>&1 &&
    fail "a value with SIGHUP went well"
grep -Fq "only accepted for realtime signals" /tmp/valued-said || fail "$(cat /tmp/valued-said)"
systemctl is-active --quiet valued.service || fail "it is gone"
