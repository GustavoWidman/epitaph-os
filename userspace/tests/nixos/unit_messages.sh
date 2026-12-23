# What the journal has of units and their jobs: systemd's words, in its order
# and with the fields that tools filter by, with either manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
id=$$
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1:
$2
is not
$3"; }
trap 'systemctl stop said-keeper-$id.target || true
    rm -rf $units/said-*-$id.*; systemctl daemon-reload' EXIT
mkdir -p $units
write() { cat > "$units/said-$1-$id.$2"; }
# Their own names, by which the one program of coreutils knows what to do. The
# shell has a `true` of its own.
sleep=$(command -v sleep)
true=${sleep%/*}/true
bash=$(readlink -f "$(command -v bash)")

write daemon service <<UNIT
[Unit]
Description=Said Daemon
[Service]
ExecStart=$sleep 1000
ExecReload=$true
UNIT
# What comes after the oneshot keeps it loaded once it is over, for systemctl
# to say which run it was.
write keeper target <<UNIT
[Unit]
After=said-once-$id.service
UNIT
write once service <<UNIT
[Unit]
Description=Said Once
[Service]
Type=oneshot
ExecStart=$true
UNIT
write failing service <<UNIT
[Unit]
Description=Said Failing
[Service]
Type=oneshot
ExecStart=$bash -c 'exit 3'
UNIT
write needing service <<UNIT
[Unit]
Description=Said Needing
Requires=said-failing-$id.service
After=said-failing-$id.service
[Service]
ExecStart=$true
UNIT
write skipped service <<UNIT
[Unit]
Description=Said Skipped
ConditionPathExists=/not/there
[Service]
ExecStart=$true
UNIT
write quiet service <<UNIT
[Unit]
Description=Said Quiet
[Service]
Type=oneshot
LogLevelMax=notice
ExecStart=$true
UNIT
write all target <<UNIT
[Unit]
Description=Said All
UNIT
write ear socket <<UNIT
[Unit]
Description=Said Ear
[Socket]
ListenStream=/run/said-$id
Service=said-daemon-$id.service
UNIT
systemctl daemon-reload

said() {
    journalctl --sync
    journalctl -q -b --no-pager -o cat "UNIT=said-$1-$id.$2" | sed "s/-$id//g"
}

systemctl start "said-daemon-$id.service"
systemctl reload "said-daemon-$id.service"
systemctl stop "said-daemon-$id.service"
same "a daemon" "$(said daemon service)" "Started Said Daemon.
Reloading Said Daemon...
Reloaded Said Daemon.
Stopping Said Daemon...
said-daemon.service: Deactivated successfully.
Stopped Said Daemon."

systemctl start "said-keeper-$id.target" "said-once-$id.service"
same "a oneshot" "$(said once service)" "Starting Said Once...
said-once.service: Deactivated successfully.
Finished Said Once."

systemctl start "said-needing-$id.service" 2> /dev/null && fail "it started without what it needs"
same "a failure" "$(said failing service)" "Starting Said Failing...
said-failing.service: Main process exited, code=exited, status=3/NOTIMPLEMENTED
said-failing.service: Failed with result 'exit-code'.
Failed to start Said Failing."
same "what needs it" "$(said needing service)" "Dependency failed for Said Needing.
said-needing.service: Job said-needing.service/start failed with result 'dependency'."

systemctl start "said-skipped-$id.service"
same "a condition" "$(said skipped service)" \
    "Said Skipped skipped, unmet condition check ConditionPathExists=/not/there"

systemctl start "said-quiet-$id.service"
same "LogLevelMax=" "$(said quiet service)" ""

systemctl start "said-all-$id.target" "said-ear-$id.socket"
systemctl stop "said-all-$id.target" "said-ear-$id.socket"
same "a target" "$(said all target)" "Reached target Said All.
Stopped target Said All."
same "a socket" "$(said ear socket)" "Listening on Said Ear.
said-ear.socket: Deactivated successfully.
Closed Said Ear."

# The fields.
has() {
    what=$1 expected=$2
    shift 2
    same "$what" "$(journalctl -q -b --no-pager -o cat "$@" | sed "s/-$id//g")" "$expected"
}
has "MESSAGE_ID of a start" "Started Said Daemon." "UNIT=said-daemon-$id.service" \
    MESSAGE_ID=39f53479d3a045ac8e11786248231fbf JOB_TYPE=start JOB_RESULT=done
has "MESSAGE_ID of a stop" "Stopped Said Daemon." "UNIT=said-daemon-$id.service" \
    MESSAGE_ID=9d1aaa27d60140bd96365438aad20286 JOB_TYPE=stop JOB_RESULT=done
has "UNIT_RESULT" "said-failing.service: Failed with result 'exit-code'." \
    "UNIT=said-failing-$id.service" \
    MESSAGE_ID=d9b373ed55a64feb8242e02dbe79a49c UNIT_RESULT=exit-code
has "EXIT_STATUS" \
    "said-failing.service: Main process exited, code=exited, status=3/NOTIMPLEMENTED" \
    "UNIT=said-failing-$id.service" EXIT_CODE=exited EXIT_STATUS=3 COMMAND=ExecStart
run=$(systemctl show -P InvocationID "said-once-$id.service")
has "INVOCATION_ID" "Starting Said Once...
said-once.service: Deactivated successfully.
Finished Said Once." "UNIT=said-once-$id.service" "INVOCATION_ID=$run"
systemctl reset-failed "said-failing-$id.service"
