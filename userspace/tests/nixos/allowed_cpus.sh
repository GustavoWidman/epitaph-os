# The CPUs and memory nodes of units, with either manager: what a service and
# its slice may use, also once that changes while the service runs.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
slice=/sys/fs/cgroup/cpus.slice
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
trap 'systemctl stop cpus.service cpus.slice || true
    rm -rf $units/cpus.service /run/systemd/system.control/cpus.*
    systemctl daemon-reload' EXIT
mkdir -p $units
cat > $units/cpus.service <<'UNIT'
[Service]
Slice=cpus.slice
ExecStart=/run/current-system/sw/bin/sleep 600
AllowedCPUs=1
AllowedMemoryNodes=0
UNIT
systemctl daemon-reload
systemctl start cpus.service
pid=$(systemctl show -P MainPID cpus.service)

# What the unit asks for, and what its process has of that.
has() {
    same "$1: AllowedCPUs" "$(systemctl show -P AllowedCPUs cpus.service)" "$2"
    same "$1: cpuset.cpus" "$(cat $slice/cpus.service/cpuset.cpus)" "$2"
    same "$1: EffectiveCPUs" "$(systemctl show -P EffectiveCPUs cpus.service)" "$3"
    same "$1: the process" "$(sed -n 's/^Cpus_allowed_list:\t//p' "/proc/$pid/status")" "$3"
    same "$1: MainPID" "$(systemctl show -P MainPID cpus.service)" "$pid"
}
has "at the start" 1 1
same "cpuset.mems" "$(cat $slice/cpus.service/cpuset.mems)" 0
for name in AllowedMemoryNodes EffectiveMemoryNodes; do
    same $name "$(systemctl show -P $name cpus.service)" 0
done
same "its startup CPUs" "$(systemctl show -P StartupAllowedCPUs cpus.service)" ""
systemctl set-property --runtime cpus.slice AllowedCPUs=0
has "a slice without its CPU" 1 0
systemctl set-property --runtime cpus.slice AllowedCPUs=0,1
has "a slice with both" 1 1
same "the slice" "$(systemctl show -P EffectiveCPUs cpus.slice)" 0-1
systemctl set-property --runtime cpus.service AllowedCPUs=0
has "another CPU" 0 0

# A unit made over the bus, and one that divides its group.
run() { timeout 10 systemd-run --quiet --wait --pipe --collect "$@"; }
said=$(run -p AllowedCPUs=1 /run/current-system/sw/bin/nproc)
same "the CPUs of a transient unit" "$said" 1
# shellcheck disable=SC2016
said=$(run -p Delegate=yes /run/current-system/sw/bin/sh -c '
    PATH=/run/current-system/sw/bin
    cat "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/cgroup.controllers"')
case " $said " in
*" cpuset "*) ;;
*) fail "the controllers of a unit with Delegate=yes: $said" ;;
esac

# Without the settings the unit has every CPU again.
systemctl set-property --runtime cpus.slice AllowedCPUs=
systemctl set-property --runtime cpus.service AllowedCPUs=
same "nothing asked for" "$(systemctl show -P AllowedCPUs cpus.service)" ""
same "all there are" "$(cat $slice/cpus.service/cpuset.cpus.effective)" \
    "$(cat /sys/fs/cgroup/cpuset.cpus.effective)"
