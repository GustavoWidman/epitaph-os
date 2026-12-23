# The built-in generators give way to a mask, and the kernel's command line
# masks, wants and runs units as systemd's debug and run generators have it.
set -eu
PATH=$PATH:/run/current-system/sw/bin

mine=/run/systemd/system-generators
line=/tmp/generators-cmdline
leave() {
    umount /proc/cmdline 2> /dev/null || true
    rm -rf "$mine" "$line" /run/systemd/system/generators-*
    systemctl daemon-reload
}
trap leave EXIT

check() {
    if [ "$2" != "$3" ]; then
        echo "$1: '$2' is not '$3'"
        exit 1
    fi
}
show() { systemctl show -P "$1" -- "$2"; }
wants() { show Wants "$1" | tr ' ' '\n' | grep "$2" || true; }

# Without a generator a reload starts no process: no number is used but the one
# of `systemctl`. systemd always has generators of its own.
numbers() {
    before=$(sh -c 'echo $$')
    "$@"
    echo $(($(sh -c 'echo $$') - before))
}
fewest() {
    for _ in 1 2 3 4 5; do numbers "$@"; done | sort -n | head -n 1
}
if [ "$(cat /proc/1/comm)" != systemd ]; then
    check "processes of a reload" "$(fewest systemctl daemon-reload)" "$(($(fewest true) + 1))"
fi

# The logins on the consoles and the mounts of /etc/fstab.
serial=$(wants getty.target '^serial-getty@')
test -n "$serial" || { echo "no serial getty is wanted: $(show Wants getty.target)"; exit 1; }
check "the root's unit file" "$(show FragmentPath -.mount)" /run/systemd/generator/-.mount
mkdir -p "$mine"
ln -s /dev/null "$mine/systemd-getty-generator"
: > "$mine/systemd-fstab-generator"
systemctl daemon-reload
check "getty.target under a masked getty generator" "$(wants getty.target '^serial-getty@')" ""
check "the root's unit file under a masked fstab generator" "$(show FragmentPath -.mount)" ""
rm -r "$mine"
systemctl daemon-reload
check "getty.target" "$(wants getty.target '^serial-getty@')" "$serial"
check "the root's unit file" "$(show FragmentPath -.mount)" /run/systemd/generator/-.mount

# The command line, read again at each reload.
for name in masked wanted; do
    printf '[Service]\nExecStart=%s infinity\n' /run/current-system/sw/bin/sleep \
        > "/run/systemd/system/generators-$name.service"
done
booted=$(show Id default.target)
{
    tr -d '\n' < /proc/cmdline
    printf ' systemd.mask=generators-masked systemd.wants=generators-wanted'
    printf ' systemd.debug_shell=ttyS1 systemd.run="/bin/sh -c true"\n'
} > "$line"
mount --bind "$line" /proc/cmdline
systemctl daemon-reload
check "a masked unit" "$(show LoadState generators-masked.service)" masked
check "a wanted unit" "$(wants default.target '^generators-')" generators-wanted.service
check "the debug shell" "$(wants default.target '^debug-shell')" debug-shell.service
case $(show DropInPaths debug-shell.service) in
    */run/systemd/generator.early/debug-shell.service.d/50-tty.conf*) ;;
    *) echo "debug shell drop-ins: $(show DropInPaths debug-shell.service)"; exit 1 ;;
esac
check "the command's unit file" "$(show FragmentPath kernel-command-line.service)" \
    /run/systemd/generator/kernel-command-line.service
grep -qx SuccessAction=exit /run/systemd/generator/kernel-command-line.service
# NixOS has its default.target in /etc, which wins over the generator's.
check "the default target" "$(show Id default.target)" "$booted"

umount /proc/cmdline
systemctl daemon-reload
check "the unit without the mask" "$(show LoadState generators-masked.service)" loaded
check "default.target" "$(wants default.target '^generators-')" ""
check "the command's unit" "$(show LoadState kernel-command-line.service)" not-found
