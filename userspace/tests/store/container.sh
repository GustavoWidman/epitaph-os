# runc: a container that an ordinary user runs, from the configuration runc
# writes by itself.
. /libexec/store/setup.sh
dir=$(mktemp -d)
mountpoint -q /sys || mount -t sysfs none /sys
mountpoint -q /sys/fs/cgroup || { mount -t cgroup2 none /sys/fs/cgroup; mounted=1; }
trap 'rm -rf $dir; [ -z "${mounted-}" ] || umount /sys/fs/cgroup' EXIT
chmod 777 $dir

cat > $dir/inside.sh <<'SH'
PATH=/bin
echo "$(id -u):$(id -g) $(hostname) $$"
echo /*
echo $(cat /proc/self/uid_map)
grep -e NoNewPrivs -e Seccomp: /proc/self/status
touch /etc/mine 2>&1
cat /proc/sys/kernel/ostype && echo x 2>&1 > /proc/sys/kernel/hostname
echo > /dev/null && echo kept > /dev/shm/file && cat /dev/shm/file
exit 7
SH
cat > $dir/run.sh <<'SH'
PATH=/nix/profile/bin:/bin
umask 022
cd $1
mkdir -p rootfs/bin rootfs/dev rootfs/etc rootfs/proc rootfs/sys
cp /bin/busybox inside.sh rootfs/bin/
for applet in cat grep hostname id sh touch; do ln -s busybox rootfs/bin/$applet; done
runc spec --rootless
sed -i 's|"terminal": true|"terminal": false|; s|"sh"|"/bin/sh", "/bin/inside.sh"|' config.json
runc --root $1/state run box 2> log
echo "= $?"
SH
out=$(/bin/su user -s /bin/sh -c "sh $dir/run.sh $dir")
is "the container" "$out" "0:0 runc 1
/bin /dev /etc /proc /sys
0 1000 1
NoNewPrivs:	1
Seccomp:	0
touch: /etc/mine: Read-only file system
Linux
/bin/inside.sh: line 7: can't create /proc/sys/kernel/hostname: Read-only file system
kept
= 7"
