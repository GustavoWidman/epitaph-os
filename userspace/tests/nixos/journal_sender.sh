# journalctl finds an entry by the program that wrote it, by its group and by
# the unit of a user's own manager.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
id=$$
bash=$(readlink -f "$(command -v bash)")
# Units of systemd do not find it in their PATH.
sleep=/run/current-system/sw/bin/sleep

found() {
    expected=$1
    shift
    actual=$(journalctl -b -o cat --no-pager "$@")
    if [ "$actual" != "$expected" ]; then
        echo "journalctl $*: $actual (wanted $expected)"
        journalctl -b -o json --no-pager MESSAGE="$expected"
        exit 1
    fi
}

# The program stays long enough to be looked up. A shell becomes the last
# command of its script, so that is not the one to wait in.
cat > "/run/systemd/system/sender-$id.service" <<UNIT
[Service]
Type=oneshot
Slice=senders-$id.slice
ExecStart=$bash -c 'echo said-$id; echo "\$\$INVOCATION_ID" > /run/sender-$id; $sleep 1.5; :' "a b"
UNIT
systemctl daemon-reload
systemctl start "sender-$id.service"
journalctl --sync
found "said-$id" "_SYSTEMD_INVOCATION_ID=$(cat "/run/sender-$id")" "_COMM=bash"
found "said-$id" "$bash" "_SYSTEMD_UNIT=sender-$id.service"
found "said-$id" "_SYSTEMD_SLICE=senders-$id.slice" "_COMM=bash"
found "said-$id" "_SYSTEMD_CGROUP=/senders.slice/senders-$id.slice/sender-$id.service" _TRANSPORT=stdout
line=$(journalctl -b -o cat --output-fields=_CMDLINE MESSAGE="said-$id")
case $line in
    "$bash -c \"echo said-$id; echo "*"\" \"a b\"") ;;
    *) echo "the command line is $line"; exit 1 ;;
esac

# Neither the program nor its group may come from the message itself.
/usr/lib/epitaph/journal-files say "MESSAGE=forged-$id
_COMM=other
_SYSTEMD_USER_UNIT=other.service
"
journalctl --sync
found "forged-$id" _COMM=journal-files "MESSAGE=forged-$id"

loginctl enable-linger visitor
# Other tests expect that the manager of this user does not run.
leave() {
    loginctl disable-linger visitor
    tries=0
    while [ -e /run/user/1000 ] && [ "$tries" -lt 120 ]; do
        tries=$((tries + 1))
        sleep 0.1
    done
}
trap leave EXIT
as_visitor() {
    setpriv --reuid visitor --regid users --clear-groups env XDG_RUNTIME_DIR=/run/user/1000 "$@"
}
tries=0
until as_visitor systemctl --user is-active basic.target > /dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 80 ]
    sleep 0.1
done
as_visitor systemd-run --user --quiet --wait --unit="own-$id" --slice=app.slice \
    "$bash" -c "echo mine-$id; $sleep 0.5; :"
journalctl --sync
found "mine-$id" "_SYSTEMD_USER_UNIT=own-$id.service" _TRANSPORT=stdout
found "mine-$id" "_SYSTEMD_USER_SLICE=app.slice" _SYSTEMD_OWNER_UID=1000 _SYSTEMD_UNIT=user@1000.service "MESSAGE=mine-$id"
found "mine-$id" "_SYSTEMD_USER_UNIT=own-$id.service" _COMM=bash
