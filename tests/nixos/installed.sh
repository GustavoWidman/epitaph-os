# One step of the `nixos-installed` or `nixos-secure-boot` boot: checks what the
# machine started, and leads to the next step.
# crates/xtask/src/test/installed.rs has their order.
set -eux
exec 2>&1
: > /run/installed-test
test=/var/lib/installed-test
profile=/nix/var/nix/profiles/system
entries=/boot/loader/entries
step=$(cat $test/step)
# The trace of the trap itself must not have the line.
ended() {
    [ "$1" = 0 ] || echo "installed-test failed: $step"
}
trap 'ended $?' EXIT

# away reboot|poweroff: the end of a step that passed. The service manager then
# stops this unit, which is no failure of the step.
away() {
    trap '' TERM
    systemctl --no-block "$1"
    exit 0
}

# fails COMMAND: as `set -e` does not end the script at a `!`.
fails() {
    if "$@"; then return 1; fi
}

kernel=linux
[ ! -e /proc/sys/kernel/epitaph_trial ] || kernel=epitaph
echo "installed: $step runs on $kernel, generation $(cat /etc/test-generation)"

system_of() {
    readlink "$test/systems/$1"
}

# started KERNEL GENERATION: what this boot is to be, with the state of all
# before it.
started() {
    test "$kernel $(cat /etc/test-generation)" = "$1 $2"
    test "$(readlink /run/current-system)" = "$(system_of "$2")"
    # Each boot adds itself to files of both systems.
    cmp $test/history $test/history.copy
    echo "$step $1" >> $test/history
    cp $test/history $test/history.copy
    test "$(cat /etc/machine-id)" = "$(cat $test/machine-id 2>/dev/null || cat /etc/machine-id)"
    cp /etc/machine-id $test/machine-id
    cat /etc/ssh/ssh_host_ed25519_key.pub > $test/host-key.new
    [ ! -e $test/host-key ] || cmp $test/host-key $test/host-key.new
    mv $test/host-key.new $test/host-key
    findmnt -n -o OPTIONS / | grep -q '^rw'
    findmnt -n -o OPTIONS /boot | grep -q '^rw'
    ss -Hltn 'sport = :22' | grep -q .
    well
}

# well: that no unit has failed.
well() {
    systemctl --failed --no-legend --plain | tee /tmp/failed
    test ! -s /tmp/failed
}

# entry_of GENERATION: the file of its boot entry.
entry_of() {
    grep -l "^options init=$(system_of "$1")/init " $entries/nixos-*.conf
}

# confirmed GENERATION: that this boot was, and that systemd-boot starts its
# generation from here on.
confirmed() {
    test "$(cat /proc/sys/kernel/epitaph_trial)" = 0
    until entry_of "$1" | grep -v '+'; do sleep 0.1; done
    # The kernel resets the machine when the service manager hangs, which begins
    # a while after the confirmation.
    for _ in $(seq 100); do
        left=$(cat /proc/sys/kernel/epitaph_watchdog)
        [ "$left" = 0 ] || break
        sleep 0.2
    done
    test "$left" -gt 200
    test "$left" -le 300
}

# The units that are up.
up() {
    systemctl list-units --state=active --plain --no-legend \
        --type=service,socket,timer,path,target,mount | cut -d ' ' -f 1 | sort
}

# mains: the main processes of the services that go on under another kernel.
mains() {
    for unit in sshd nginx dbus dhcpcd nscd systemd-udevd installed-test; do
        echo "$unit $(systemctl show --value --property MainPID $unit)"
    done
}

# has_kernel_of GENERATION: whether the kernel of its entry runs.
has_kernel_of() {
    grep -qw "init=$(system_of "$1")/init" /proc/cmdline
}

# follower PROPERTY: what the unit has that starts the kernel of a switch.
follower() {
    systemctl show --value --property "$1" epitaph-next-kernel-on-switch
}

# runs_already: that a start leaves the kernel of the default entry alone, as it
# is the one that runs.
runs_already() {
    mains > /tmp/mains
    up > /tmp/up
    chosen=$(sed -n 's/^preferred //p' /boot/loader/loader.conf)
    echo "The kernel of the boot entry $chosen runs already." > /tmp/wanted
    epitaph-next-kernel start | tee /tmp/said
    cmp /tmp/said /tmp/wanted
    epitaph-next-kernel look | head -n 1 | cmp - /tmp/wanted
    mains | cmp - /tmp/mains
    up | cmp - /tmp/up
}

# checks: that the module's check passes, but not while sshd hangs.
checks() {
    unit=$(systemctl cat epitaph-confirm | sed -n 's|^ExecStart=\(/nix/store/[^ ]*\).*|\1|p')
    check=$(grep -o '/nix/store/[^ ;]*-epitaph-check' "$unit")
    timeout 5 "$check"
    systemctl kill --kill-whom=main -s STOP sshd
    # The port is as it was.
    ss -Hltn 'sport = :22' | grep -q .
    fails timeout 5 "$check"
    systemctl kill --kill-whom=main -s CONT sshd
    "$check"
}

# logged STEP KERNEL: that the journal has the boot of STEP on the KERNEL.
logged() {
    journalctl --no-pager -u installed-test -o cat |
        grep "^installed: $1 runs on $2," >/dev/null
}

# to GENERATION ACTION: as nixos-rebuild does once the system is built.
to() {
    nix-env -p $profile --set "$(system_of "$1")"
    "$(system_of "$1")/bin/switch-to-configuration" "$2" 2>&1 | tee /tmp/switch
    test "${PIPESTATUS[0]}" = 0
}

# next STEP: this one passed, and STEP comes after the next start. The service
# manager writes to the console when that has room. A crash leaves no time for it,
# and a shutdown that stops the getty throws away what the port has not sent. So
# this line goes there directly. stty waits until the port has sent it.
next() {
    echo "$1" > $test/step
    sync
    echo "installed: $step passed" > /dev/console
    stty -F /dev/console "$(stty -F /dev/console -g)"
}

crash() {
    journalctl --sync
    echo c > /proc/sysrq-trigger
    sleep infinity
}

# After a boot that failed: the host measures until it has sshd's greeting, and
# has to get there before the step ends. sshd logs that it cannot read the reply.
answered() {
    until journalctl --no-pager -b -t sshd -t sshd-session | grep -q ': invalid format'; do
        sleep 0.1
    done
}

# variable NAME-GUID: what the firmware keeps, without its four bytes of attributes.
variable() {
    tail -c +5 "/sys/firmware/efi/efivars/$1" | tr -d '\0'
}

# has_secure_boot: whether the firmware says that it is on.
has_secure_boot() {
    test "$(od -An -tu1 -j4 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c)" -eq 1
}

# file_of KEY GENERATION: the file on the ESP that its entry names.
file_of() {
    sed -n "s,^$1 /,/boot/,p" "$(entry_of "$2")"
}

# flip FILE: changes one bit in the middle of it.
flip() {
    at=$(($(stat -c %s "$1") / 2))
    byte=$(od -An -tu1 -j$at -N1 "$1")
    printf "\\x$(printf %x $((byte ^ 1)))" | dd of="$1" bs=1 seek=$at conv=notrunc status=none
    sync
}

# refused REASON: that the newest generation was passed over for REASON and the
# one before started. Puts the files of the newest back.
refused() {
    started epitaph signed
    has_secure_boot
    variable SurtrReport-29643a5a-0699-403d-9462-1faa6d78862d | tee /tmp/report
    grep "^skipped=nixos-.*$1" /tmp/report
    rm "$(entry_of newer)"
    cp -r $test/esp/. /boot
}

case $step in
    install)
        started linux plain
        rm $entries/first.conf
        # It takes a restart.
        for action in switch test; do
            fails "$(system_of hangs)/bin/switch-to-configuration" $action > /tmp/switch 2>&1
            grep "'nixos-rebuild boot' in place of '$action'" /tmp/switch
        done
        test "$(readlink /run/current-system)" = "$(system_of plain)"
        fails entry_of hangs
        to hangs boot
        entry_of hangs | grep '+1\.conf$'
        # The Linux that runs is no generation on trial.
        entry_of plain | grep -v '+'
        next fallen
        ;;
    fallen)
        started linux plain
        answered
        entry_of hangs | grep '+0-1\.conf$'
        entry_of plain | grep -v '+'
        # A generation of Epitaph has nothing of Linux in it.
        for name in kernel initrd kernel-modules; do
            readlink -f "/run/current-system/$name" | cut -d / -f 1-4
        done | sort -u > /tmp/linux
        grep -- '-linux-' /tmp/linux
        nix-store --query --requisites "$(system_of one)" | sort |
            comm -12 - /tmp/linux | tee /tmp/found
        test ! -s /tmp/found
        to one boot
        entry_of one | grep '+1\.conf$'
        grep '^title .*(Epitaph 1\.2\.3)' "$(entry_of one)"
        next settled
        ;;
    settled)
        started epitaph one
        confirmed one
        # The check of the configuration ran after those of the module.
        test -e /run/host-check
        logged fallen linux
        grep -qx "preferred $(basename "$(entry_of one)")" /boot/loader/loader.conf
        # Linux stays in the menu with its files.
        sed -n 's,^\(linux\|initrd\) /,/boot/,p' "$(entry_of plain)" > /tmp/files
        test "$(xargs ls < /tmp/files | wc -l)" = 2
        checks
        runs_already
        # The kernel is the same, so an upgrade does not restart the machine.
        echo one > /run/upgrade
        systemctl start nixos-upgrade
        test "$(paste -sd ' ' /run/upgraded)" = "boot switch"
        test ! -e /run/systemd/shutdown/scheduled
        next swaps
        crash
        ;;
    swaps)
        # The entry of a boot that was confirmed has no count any more, and its
        # next boots need no check.
        started epitaph one
        confirmed one
        test ! -e /run/host-check
        # systemd put what the kernel before this one said last from the
        # firmware's variables onto the disk.
        systemctl show --property Result,ExecMainStatus systemd-pstore | sort | tee /tmp/said
        printf 'ExecMainStatus=0\nResult=success\n' | cmp - /tmp/said
        find /var/lib/systemd/pstore -name dmesg.txt \
            -exec grep -h 'Epitaph panic: a crash' {} + | grep -q .
        test -z "$(ls /sys/fs/pstore)"
        up | tee /run/up
        mains | tee /run/mains
        to two switch
        until has_kernel_of two; do sleep 0.1; done
        until [ "$(follower ActiveState)" = inactive ]; do sleep 0.1; done
        test "$(follower Result)" = success
        mains | cmp - /run/mains
        test "$(readlink /run/booted-system)" = "$(system_of two)"
        until [ "$(cat /proc/sys/kernel/epitaph_trial)" = 0 ]; do sleep 0.1; done
        test -e /run/host-check
        # All units are up that were before, or soon.
        for _ in $(seq 100); do
            up | comm -13 - /run/up | tee /tmp/missing
            [ -s /tmp/missing ] || break
            sleep 0.2
        done
        test ! -s /tmp/missing
        well
        runs_already
        # The firmware has not started it yet.
        entry_of two | grep '+1\.conf$'
        to rejected boot
        next spared
        ;;
    spared)
        # The newest generation with a try left.
        started epitaph two
        answered
        confirmed two
        test -e /run/host-check
        logged swaps epitaph
        entry_of rejected | grep '+0-1\.conf$'
        # systemd-boot passes over the entry that comes first.
        fails epitaph-next-kernel look > /tmp/said 2>&1
        grep "bootctl set-oneshot $(basename "$(entry_of rejected)" +0-1.conf)" /tmp/said
        # A generation of Linux is the next start as on any NixOS.
        to plain boot
        fails grep preferred /boot/loader/loader.conf
        chosen=$(sed -n 's/^default //p' /boot/loader/loader.conf)
        entry_of plain | grep -x "$entries/$chosen"
        next end
        away poweroff
        ;;
    enroll)
        started epitaph unsigned
        fails has_secure_boot
        rm $entries/first.conf
        sbctl create-keys
        to signed boot
        sbctl enroll-keys --microsoft
        next signed
        ;;
    signed)
        started epitaph signed
        has_secure_boot
        confirmed signed
        to newer boot
        mkdir -p $test/esp
        (cd /boot && cp --parents EFI/nixos/* loader/entries/* $test/esp)
        fails cmp "$(file_of linux signed)" "$(file_of linux newer)"
        fails cmp "$(file_of initrd signed)" "$(file_of initrd newer)"
        flip "$(file_of linux newer)"
        next other-kernel
        ;;
    other-kernel)
        refused 'Secure Boot knows no signature of'
        sed -i '/^options /s/$/ rescue/' "$(entry_of newer)"
        next other-entry
        ;;
    other-entry)
        refused 'is not one of the signed files'
        flip "$(file_of initrd newer)"
        next other-initramfs
        ;;
    other-initramfs)
        refused 'is not one of the signed files'
        next whole
        ;;
    whole)
        # Nothing but the changes kept it from starting.
        started epitaph newer
        has_secure_boot
        confirmed newer
        next end
        away poweroff
        ;;
    *) false ;;
esac
away reboot
