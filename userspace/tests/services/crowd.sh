# Connections that a user holds leave some for the others and for root, and
# services do not have the manager's limits.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/crowd.service <<'UNIT'
[Unit]
StartLimitIntervalSec=0
[Service]
ExecStart=/bin/sleep 1000
UNIT
/usr/lib/epitaph/peer crowd || fail "a user keeps the others out"
files() {
    sed -n 's/^Max open files *\([0-9]*\) .*/\1/p' "$1"
}
[ "$(files /proc/1/limits)" -gt 4096 ] || fail "the manager has $(files /proc/1/limits) descriptors"
same "the descriptors of a service" "$(as_service '' "sed -n 's/^Max open files *\([0-9]*\) .*/\1/p' /proc/self/limits")" 1024
same "the limit it asks for" "$(as_service LimitNOFILE=5000:6000 "sed -n 's/^Max open files *\([0-9]*\) *\([0-9]*\) .*/\1 \2/p' /proc/self/limits")" "5000 6000"
