# `SourcePath=`, which says what a unit was made from, with either manager: the
# property of every instance of a template, the `Loaded:` line of `status`, and
# a reload that is needed once the source changes. Quadlet writes it, and podman
# finds the instances of a file by it.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
units=/run/systemd/system
bin=/run/current-system/sw/bin
here=/run/sourced
fail() {
    echo "$*"
    exit 1
}
trap 'systemctl stop sourced@a.service sourced@b.service || true
    ! mountpoint -q $here/mount || umount $here/mount
    rm -rf $units/sourced* $here
    systemctl daemon-reload' EXIT
mkdir -p $units $here/mount
: > $here/sourced.container
printf '[Unit]\nSourcePath=%s/%%p.container\n[Service]\nExecStart=%s/sleep 600\n' $here $bin \
    > $units/sourced@.service
printf '[Unit]\nSourcePath=relative/file\n[Service]\nExecStart=%s/sleep 600\n' $bin \
    > $units/sourced-relative.service
printf '[Unit]\nSourcePath=/proc/nothing\nRefuseManualStop=yes\n[Service]\nExecStart=%s/sleep 600\n' $bin \
    > $units/sourced-kernel.service
systemctl daemon-reload
systemctl start sourced@a.service sourced@b.service

source=$here/sourced.container
is() { # unit, property, value
    said=$(systemctl show -P "$2" "$1")
    [ "$said" = "$3" ] || fail "$1: $2 is '$said', not '$3'"
}
for unit in sourced@a.service sourced@b.service; do
    is $unit SourcePath $source
    is $unit FragmentPath $units/sourced@.service
    is $unit NeedDaemonReload no
    path=$(busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager LoadUnit s $unit | cut -d'"' -f2)
    said=$(busctl get-property org.freedesktop.systemd1 "$path" \
        org.freedesktop.systemd1.Unit SourcePath)
    [ "$said" = "s \"$source\"" ] || fail "$unit on the bus: $said"
    said=$(systemctl status $unit)
    echo "$said" | grep -qF "Loaded: loaded ($source" || fail "$said"
    said=$(systemctl cat $unit)
    echo "$said" | grep -qxF "# $units/sourced@.service" || fail "$said"
done
is sourced-relative.service SourcePath ""
is sourced-kernel.service SourcePath /proc/nothing
is sourced-kernel.service NeedDaemonReload no

touch -d "@$(($(date +%s) + 60))" $source
is sourced@a.service NeedDaemonReload yes
systemctl daemon-reload
is sourced@a.service NeedDaemonReload no
rm $source
is sourced@a.service NeedDaemonReload yes
systemctl daemon-reload
is sourced@b.service NeedDaemonReload yes

# A mount that only the kernel's table knows of.
mount -t tmpfs none $here/mount
for _ in $(seq 100); do
    systemctl is-active -q run-sourced-mount.mount && break
    sleep 0.1
done
is run-sourced-mount.mount SourcePath /proc/self/mountinfo
is run-sourced-mount.mount NeedDaemonReload no
