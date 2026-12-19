# Check the scope from outside the container. A private cgroup namespace
# would make both the initial process and an exec see just "/" there.
set -eu
export PATH=$PATH:/run/current-system/sw/bin
bash=$(readlink -f "$(command -v bash)")
tools=$(dirname "$(readlink -f "$(command -v sleep)")")
root=$(mktemp -d)
mkdir "$root/etc"
tar -C "$root" -cf /tmp/scope.tar .

lookup() {
    busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager GetUnit s "$unit"
}

scope() {
    engine=$1
    "$engine" import /tmp/scope.tar scope-test > /dev/null
    id=$("$engine" run -d --network none --cgroupns host -v /nix/store:/nix/store:ro \
        -v /dev/vda:/disk:ro scope-test "$tools/sleep" 120)
    trap '"$engine" rm -f "$id" > /dev/null' EXIT
    unit=$2-$id.scope
    group=/$3/$unit
    echo "$engine started $unit"
    lookup
    test "$(systemctl show -P ActiveState "$unit")" = active
    test "$(systemctl show -P ControlGroup "$unit")" = "$group"
    pid=$("$engine" inspect -f '{{.State.Pid}}' "$id")
    member=$(cat "/proc/$pid/cgroup")
    # crun puts the process in a subgroup of the delegated scope.
    case "$member" in
        "0::$group"|"0::$group/"*) ;;
        *) echo "unexpected group for $pid: $member"; exit 1 ;;
    esac
    grep -qx "$pid" "/sys/fs/cgroup${member#0::}/cgroup.procs"
    said=$("$engine" exec "$id" "$tools/cat" /proc/self/cgroup)
    [ "$said" = "$member" ] || { echo "exec in $said, expected $member"; exit 1; }

    # A bind mount makes the node visible. The device filter must still
    # deny opening it even as root, while /dev/null stays usable.
    "$engine" exec "$id" "$bash" -ec 'test -b /disk; : > /dev/null; ! ( : < /disk )'
    "$engine" stop -t 1 "$id" > /dev/null
    for _ in $(seq 100); do
        if [ ! -d "/sys/fs/cgroup$group" ] && ! reply=$(lookup 2>&1); then
            echo "$reply" | grep -Fq "Unit $unit not loaded." || { echo "$reply"; exit 1; }
            "$engine" rm "$id" > /dev/null
            trap - EXIT
            return
        fi
        sleep 0.05
    done
    echo "$unit still present after stop"
    exit 1
}

scope docker docker system.slice
scope podman libpod machine.slice
