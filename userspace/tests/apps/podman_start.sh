# What a container costs that does next to nothing: podman makes it on an
# overlay with crun, runs `id` in it and removes it. The mean of ten, after one
# that is not timed, printed as a `bench` line to /dev/console and not judged.
. /libexec/apps/setup.sh

mountpoint -q /sys || mount -t sysfs none /sys
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
mkdir -p /dev/pts /dev/shm /dev/mqueue /run /var/lib /var/tmp /etc/containers
mountpoint -q /dev/pts || mount -t devpts -o gid=5,mode=620,ptmxmode=666 none /dev/pts
mountpoint -q /dev/shm || mount -t tmpfs -o mode=1777 none /dev/shm

dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT
echo '{ "default": [{ "type": "insecureAcceptAnything" }] }' > $dir/policy.json
cat > $dir/containers.conf <<'CONF'
[engine]
cgroup_manager = "cgroupfs"
events_logger = "file"
CONF
cat > $dir/storage.conf <<CONF
[storage]
driver = "overlay"
graphroot = "$dir/storage"
runroot = "$dir/run"
CONF
export CONTAINERS_CONF=$dir/containers.conf CONTAINERS_STORAGE_CONF=$dir/storage.conf
mkdir -p $dir/root/bin $dir/root/etc
busybox=/bin/busybox
if test -x /libexec/apps/busybox; then busybox=/libexec/apps/busybox; fi
cp "$busybox" $dir/root/bin/busybox
ln -s busybox $dir/root/bin/id
echo 'root:x:0:0:root:/:/bin/sh' > $dir/root/etc/passwd
tar -C $dir/root -cf $dir/root.tar .
podman import --signature-policy $dir/policy.json -q $dir/root.tar start > /dev/null ||
    fail "podman import"

run() {
    out=$(podman run --rm --network none start id -u) || fail "podman run: $out"
    [ "$out" = 0 ] || fail "the container printed '$out'"
}
run
runs=10
start=$(date +%s%N)
for _ in $(seq $runs); do run; done
echo "bench podman_run $((($(date +%s%N) - start) / runs / 1000000)) ms" > /dev/console
podman rmi -f start > /dev/null
