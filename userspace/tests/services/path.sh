# A path unit starts its service when the file is there.
. /usr/lib/epitaph/lib

systemctl start wake.path || fail "wake.path did not start"
property wake.service ActiveState inactive
touch /run/wake
until_ is wake.service active
systemctl stop wake.path

# A reload has a path that waits watch the file that its changed unit names.
watched() {
    printf '[Path]\nPathExists=%s\nUnit=watched.service\n' "$1" > /run/systemd/system/watched.path
    systemctl daemon-reload || fail "the units were not read again"
}
cat > /run/systemd/system/watched.service <<'UNIT'
[Service]
ExecStart=/bin/sleep infinity
UNIT
watched /run/first
systemctl start watched.path || fail "watched.path did not start"
watched /run/second
touch /run/first
sleep 1
property watched.service ActiveState inactive
touch /run/second
until_ is watched.service active
systemctl stop watched.path watched.service

# A directory with only hidden files and backups in it counts as empty.
mkdir /run/spool
touch /run/spool/.keep /run/spool/job~
cat > /run/systemd/system/watched.path <<'UNIT'
[Path]
DirectoryNotEmpty=/run/spool
UNIT
systemctl daemon-reload
systemctl start watched.path || fail "watched.path did not start for a directory"
touch /run/spool/.other
sleep 1
property watched.service ActiveState inactive
touch /run/spool/job
until_ is watched.service active
systemctl stop watched.path watched.service

# A service may change the path that starts it: nobody watches as long as it runs.
cat > /run/systemd/system/self.path <<'UNIT'
[Path]
PathChanged=/run/self
UNIT
cat > /run/systemd/system/self.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo run >> /run/self; echo run $TRIGGER_UNIT $TRIGGER_PATH >> /run/runs'
UNIT
# That it appears is a change as well, and comes before the end of the first write.
: > /run/self
systemctl daemon-reload
systemctl start self.path || fail "self.path did not start"
has_run() {
    [ "$(wc -l < /run/runs)" = "$1" ] && is self.service inactive
}
: > /run/runs
echo change > /run/self
until_ has_run 1
sleep 1
has_run 1 || fail "self.service started itself: $(wc -l < /run/runs) runs"
property self.path ActiveState active
echo change > /run/self
until_ has_run 2
systemctl stop self.path
# It is told what it runs for.
same "what started self.service" "$(sort -u /run/runs)" "run self.path /run/self"
