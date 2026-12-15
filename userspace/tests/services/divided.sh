# A service may divide its group, and nothing else of it.
. /usr/lib/epitaph/lib

group=/system.slice/divided.service
systemctl start divided.service || fail "$(journalctl -u divided -o cat)"
same "the group of the main process" "$(cat /run/divided/main)" "0::$group/supervisor"
same "the group before it" "$(cat /run/divided/before)" "0::$group/.control"
systemctl reload divided.service || fail "it did not reload"
same "the group of the reload" "$(cat /run/divided/reload)" "0::$group/.control"
same "who has the group" "$(stat -c %U /sys/fs/cgroup$group)" user
same "who has its limits" "$(stat -c %U /sys/fs/cgroup$group/memory.max)" root
same "the limit of its worker" "$(cat /sys/fs/cgroup$group/worker/pids.max)" 3
systemctl stop divided.service
property divided.service Result success
[ ! -e /sys/fs/cgroup$group ] || fail "its group is still there"
