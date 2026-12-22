# One step of the `nixos-installed` boot: checks what the machine started, and
# leads to the next step. crates/xtask/src/test/installed.rs has their order.
set -eux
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

# fails COMMAND: as `set -e` does not end the script at a `!`.
fails() {
    if "$@"; then return 1; fi
}

kernel=linux
[ ! -e /proc/sys/kernel/epitaph_trial ] || kernel=epitaph
echo "installed: $step runs on $kernel, generation $(cat /etc/test-generation)"

# started KERNEL GENERATION: what this boot is to be, with the state of all
# before it.
started() {
    test "$kernel $(cat /etc/test-generation)" = "$1 $2"
    system=$(readlink "$test/systems/$2")
    [ "$1" = linux ] || system=$(readlink "$system/epitaph")
    test "$(readlink /run/current-system)" = "$system"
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
    systemctl --failed --no-legend --plain | tee /tmp/failed
    test ! -s /tmp/failed
}

confirmed() {
    test "$(cat /proc/sys/kernel/epitaph_trial)" = 0
    # The check of the configuration ran after those of the module.
    test -e /run/host-check
    test "$(cat /var/lib/epitaph/counts)" = yes
    grep -q '^preferred epitaph-' /boot/loader/loader.conf
}

# logged STEP KERNEL: that the journal has the boot of STEP on the KERNEL.
logged() {
    journalctl --no-pager -u installed-test -o cat |
        grep "^installed: $1 runs on $2," >/dev/null
}

# to GENERATION ACTION: as nixos-rebuild does once the system is built.
to() {
    nix-env -p $profile --set "$(readlink "$test/systems/$1")"
    $profile/bin/switch-to-configuration "$2" 2>&1 | tee /tmp/switch
    test "${PIPESTATUS[0]}" = 0
}

next() {
    echo "$1" > $test/step
    sync
    echo "installed: $step passed"
}

# What a switch that fails must leave as it was.
state() {
    readlink $profile /run/current-system
    find /boot -type f -exec sha256sum {} + | sort
}

case $step in
    install)
        started linux plain
        rm $entries/plain.conf
        to one switch
        test "$(cat /etc/test-generation)" = one
        # Nothing is known of the firmware yet, so NixOS stays the default.
        fails grep preferred /boot/loader/loader.conf
        ls $entries/epitaph-*+1*.conf
        next first
        ;;
    first)
        started epitaph one
        confirmed
        logged install linux
        ls $entries/epitaph-*+1*.conf
        # A generation that does not build changes nothing.
        state > /tmp/before
        fails nix-env -p $profile --set -f $test/broken.nix
        state | cmp - /tmp/before
        # One without the module is installed with `boot`, and NixOS is the
        # default then. The next switch prefers Epitaph again.
        to plain boot
        fails grep preferred /boot/loader/loader.conf
        ls $entries/epitaph-*+1*.conf
        to two switch
        test "$(cat /etc/test-generation)" = two
        test "$(readlink /run/current-system)" = "$(readlink "$(readlink $test/systems/two)/epitaph")"
        grep -q 'the next boot starts epitaph-' /tmp/switch
        grep '^preferred epitaph-' /boot/loader/loader.conf
        next second
        ;;
    second)
        started epitaph two
        confirmed
        next crashed
        # What this script prints goes through a pipe to `tee`, which can
        # still have it when the sync is over.
        echo "installed: the last words before the crash" | systemd-cat
        journalctl --sync
        echo c > /proc/sysrq-trigger
        sleep infinity
        ;;
    crashed)
        # A boot that was good starts Epitaph again, however it ends.
        started epitaph two
        confirmed
        test "$(cat /var/lib/epitaph/crashes)" = 2
        journalctl --no-pager -b -1 -o cat | tail -n 20 | tee /tmp/last
        grep -q "^installed: the last words before the crash" /tmp/last
        # The host picks the newest NixOS from the menu of the next boot.
        sed -i 's/^timeout .*/timeout menu-force/' /boot/loader/loader.conf
        grep -q '^timeout menu-force' /boot/loader/loader.conf
        next menu
        ;;
    menu)
        # The switch on Epitaph made the generation for both systems.
        started linux two
        to exits boot
        next exits
        ;;
    exits)
        started linux exits
        logged first epitaph
        logged crashed epitaph
        # The power goes while a switch arms the entry that failed: the file
        # of the failed boot is still there beside the one with a try.
        chosen=$(cat /var/lib/epitaph/chosen)
        spent=$entries/${chosen%.conf}+0-1.conf
        cp "$spent" $test/spent
        to exits boot
        test ! -e "$spent"
        cp $test/spent "$spent"
        next twice
        ;;
    twice)
        # The second boot failed as well, and took the try all the same.
        started linux exits
        ls "$entries/$(basename "$(cat /var/lib/epitaph/chosen)" .conf)+0-2.conf"
        to panics boot
        next panics
        ;;
    panics)
        started linux panics
        to waits boot
        next waits
        ;;
    waits)
        started linux waits
        next stays
        ;;
    stays)
        # NixOS stays until the next switch.
        started linux waits
        rm /var/lib/epitaph/counts
        to one boot
        # systemd-boot cannot rename a read-only file, and starts it all the
        # same, as with a firmware that cannot rename.
        chosen=$(cat /var/lib/epitaph/chosen)
        chmod a-w "$entries/${chosen%.conf}+1"*.conf
        next uncounted
        ;;
    uncounted)
        started epitaph one
        test "$(cat /proc/sys/kernel/epitaph_trial)" = 0
        test "$(cat /var/lib/epitaph/counts)" = no
        fails grep preferred /boot/loader/loader.conf
        next back
        ;;
    back)
        started linux one
        to two boot
        grep -q "did not lower the count" /tmp/switch
        fails grep preferred /boot/loader/loader.conf
        next end
        systemctl --no-block poweroff
        exit 0
        ;;
    *) false ;;
esac
systemctl --no-block reboot
