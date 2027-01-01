# One step of a `nixos-installed` boot: checks what the machine started, and
# leads to the next step. crates/xtask/src/test/installed.rs has their order.
set -eux
exec 2>&1
: > /run/installed-test
test=/var/lib/installed-test
profile=/nix/var/nix/profiles/system
entries=/boot/loader/entries
once=/sys/firmware/efi/efivars/LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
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

# system_of GENERATION: what runs on Epitaph, which is a half of a generation that
# has Linux too.
system_of() {
    system=$(readlink "$test/systems/$1")
    readlink "$system/epitaph" || echo "$system"
}

# started KERNEL GENERATION: what this boot is to be, with the state of all
# before it.
started() {
    test "$kernel $(cat /etc/test-generation)" = "$1 $2"
    system=$(readlink "$test/systems/$2")
    [ "$1" = linux ] || system=$(system_of "$2")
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
    guarded
}

# entry_of GENERATION: the file of NixOS's boot entry for it.
entry_of() {
    grep -l "^options init=$(readlink "$test/systems/$1")/init " $entries/nixos-*.conf
}

# blessed GENERATION: that this boot was confirmed, and that systemd-boot starts
# its generation from here on, if Epitaph is alone.
blessed() {
    test "$(cat /proc/sys/kernel/epitaph_trial)" = 0
    until entry_of "$1" | grep -v '+'; do sleep 0.1; done
    guarded
}

# guarded: that the kernel resets the machine when the service manager hangs,
# unless the configuration of the generation says otherwise. It begins a while
# after the confirmation.
guarded() {
    most=300
    [ "$(cat /etc/test-generation)" != strict ] || most=30
    if [ "$(cat /etc/test-generation)" = two ]; then
        sleep 2
        test "$(cat /proc/sys/kernel/epitaph_watchdog)" = 0
        return
    fi
    for _ in $(seq 100); do
        left=$(cat /proc/sys/kernel/epitaph_watchdog)
        [ "$left" = 0 ] || break
        sleep 0.2
    done
    test "$left" -gt $((most * 2 / 3))
    test "$left" -le $most
}

# whole: that all units are up that were at the time of `remember`, or soon.
whole() {
    for _ in $(seq 100); do
        up | comm -13 - /run/up > /tmp/missing
        [ -s /tmp/missing ] || return 0
        sleep 0.2
    done
    cat /tmp/missing
    return 1
}

# refused PATTERN COMMAND...: that the command changes nothing and says why.
refused() {
    pattern=$1
    shift
    if "$@" > /tmp/said 2>&1; then return 1; fi
    cat /tmp/said
    grep -q "$pattern" /tmp/said
    test "$(cat /sys/kernel/kexec_loaded)" = 0
    whole
}

# mains: the main processes of the services that go on under another kernel.
mains() {
    for unit in sshd nginx dbus dhcpcd nscd systemd-udevd installed-test; do
        echo "$unit $(systemctl show --value --property MainPID $unit)"
    done
}

# has_kernel_of GENERATION: whether the kernel of its entry runs.
has_kernel_of() {
    grep -Eqw "epitaph.system=$(system_of "$1")|init=$(system_of "$1")/init" /proc/cmdline
}

# follower PROPERTY: what the unit has that starts the kernel of a switch.
follower() {
    systemctl show --value --property "$1" epitaph-next-kernel-on-switch
}

# follower_said PATTERN: that the last run of that unit did.
follower_said() {
    journalctl --sync
    journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(follower InvocationID)" |
        tee /tmp/said
    grep -q "$1" /tmp/said
}

# in_memory: the swap area that zram-generator made.
in_memory() {
    swapon --noheadings --raw --show=NAME,SIZE,PRIO | grep '^/dev/zram0 '
}

# onward GENERATION [--again]: starts its kernel under the running services,
# with the word also if it is the one that runs.
onward() {
    mains | tee /tmp/mains
    in_memory | tee /tmp/area
    manager=$(readlink /proc/1/exe)
    epitaph-next-kernel start ${2+"$2"}
    mains | cmp - /tmp/mains
    test -s /tmp/area
    in_memory | cmp - /tmp/area
    has_kernel_of "$1"
    test "$(readlink /run/booted-system)" = "$(system_of "$1")"
    # The service manager is still that of the first kernel, and the garbage
    # collector keeps its programs. Some versions of Nix put the name of a root
    # in quotes.
    test "$(readlink /proc/1/exe)" = "$manager"
    test "$(readlink -f /usr/lib/epitaph/init)" = "$manager"
    # The command is that of the generation.
    test "$(readlink -f "$(command -v epitaph-next-kernel)")" = \
        "$(readlink -f /run/current-system/epitaph-programs/init)"
    nix-store --gc --print-roots | tr -d '"' |
        grep -x "/usr/lib/epitaph -> $(readlink /usr/lib/epitaph)"
}

# runs_already [SETTINGS]: that a start leaves the kernel of the default entry
# alone, as it is the one that runs, and names SETTINGS that it has there alone.
runs_already() {
    mains > /tmp/mains
    up > /tmp/up
    ls $entries > /tmp/entries
    chosen=$(sed -n 's/^preferred //p' /boot/loader/loader.conf)
    {
        echo "The kernel of the boot entry $chosen runs already."
        [ $# = 0 ] || echo "The entry has other settings for it: $1. They need a restart of" \
            "the machine, or \`epitaph-next-kernel start --again\`."
    } > /tmp/wanted
    epitaph-next-kernel start | tee /tmp/said
    cmp /tmp/said /tmp/wanted
    # The look has more to say, and finds the units of another generation.
    epitaph-next-kernel look > /tmp/said 2>&1 || :
    head -n $(($# + 1)) /tmp/said | cmp - /tmp/wanted
    mains | cmp - /tmp/mains
    up | cmp - /tmp/up
    ls $entries | cmp - /tmp/entries
}

# held: that nobody confirms the boot of the kernel that runs.
held() {
    test "$(cat /proc/sys/kernel/epitaph_trial)" != 0
    until [ "$(systemctl is-active epitaph-confirm)" = activating ]; do sleep 0.1; done
}

# checks: that the module's check passes, but not while sshd hangs or after
# the way out is gone.
checks() {
    unit=$(systemctl cat epitaph-confirm | sed -n 's|^ExecStart=\(/nix/store/[^ ]*\).*|\1|p')
    check=$(grep -o '/nix/store/[^ ;]*-epitaph-good' "$unit")
    timeout 5 "$check"
    systemctl kill --kill-whom=main -s STOP sshd
    # The port is as it was. The check would wait 10 s at each address, longer
    # than the host lets sshd be silent.
    ss -Hltn 'sport = :22' | grep -q .
    fails timeout 5 "$check"
    systemctl kill --kill-whom=main -s CONT sshd
    "$check"
    # The lease is gone. QEMU names no router in that of an isolated network.
    test -z "$(ip route show default)"
    ip route add default via 10.0.2.2
    "$check"
    ip route del default
    [ -z "$(ip -6 route show default)" ] || ip -6 route del default
    fails "$check"
    ip route add default via 10.0.2.2
    "$check"
}

# logged STEP KERNEL: that the journal has the boot of STEP on the KERNEL.
logged() {
    journalctl --no-pager -u installed-test -o cat |
        grep "^installed: $1 runs on $2," >/dev/null
}

# admin COMMAND...: over SSH, by the address that others have.
admin() {
    address=$(ip -4 -o addr show eth0 | sed 's/.* inet \([0-9.]*\).*/\1/')
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
        -i $test/key "root@$address" "$@"
}

# to GENERATION ACTION: as nixos-rebuild does once the system is built. In the
# life that leaves Epitaph it runs in an SSH session, as with a deployment.
to() {
    system=$(readlink "$test/systems/$1")
    [ "$2" = test ] || nix-env -p $profile --set "$system"
    by=
    ! grep -q leave /etc/installed-life || by=admin
    $by "$system/bin/switch-to-configuration" "$2" 2>&1 | tee /tmp/switch
    test "${PIPESTATUS[0]}" = 0
}

# say WORD: that the step passed, or hangs. The service manager writes to the
# console when that has room. A crash leaves no time for it, and a shutdown that
# stops the getty throws away what the port has not sent. So this line goes there
# directly. stty waits until the port has sent it.
say() {
    echo "installed: $step $1" > /dev/console
    stty -F /dev/console "$(stty -F /dev/console -g)"
}

# next STEP: this one passed, and STEP comes after the next start.
next() {
    echo "$1" > $test/step
    sync
    say passed
}

crash() {
    journalctl --sync
    echo c > /proc/sysrq-trigger
    sleep infinity
}

# PID 1 gets no CPU any more, and all else goes on.
freeze() {
    stuck=/sys/fs/cgroup/stuck
    mkdir $stuck
    echo 1 > $stuck/cgroup.procs
    echo 1 > $stuck/cgroup.freeze
    until grep -qx 'frozen 1' $stuck/cgroup.events; do sleep 0.1; done
    say hangs
    sleep infinity
}

# No CPU runs a task or takes an interrupt any more. One waits for a lock, which
# is where the kernel looks at the time. The others do nothing at all.
lock() {
    findmnt /sys/kernel/debug > /dev/null || mount -t debugfs none /sys/kernel/debug
    grep -qx HARDLOCKUP /sys/kernel/debug/provoke-crash/DIRECT
    how=SPINLOCKUP
    for cpu in $(seq 0 $(($(nproc) - 1))); do
        # shellcheck disable=SC2016
        taskset -c "$cpu" "$BASH" -c '
            until [ -e /run/lock-up ]; do :; done
            echo "$0" > /sys/kernel/debug/provoke-crash/DIRECT
        ' $how &
        how=HARDLOCKUP
    done
    say hangs
    : > /run/lock-up
    sleep infinity
}

# The entry of this boot has no try left, so a boot that does not shut down is
# the last one of Epitaph.
last_try() {
    chosen=$(cat /var/lib/epitaph/chosen)
    ls "$entries/${chosen%.conf}+0-"*.conf
    fails ls "$entries/${chosen%.conf}+1"*.conf
}

# The units that are up.
up() {
    systemctl list-units --state=active --plain --no-legend \
        --type=service,socket,timer,path,target,mount | cut -d ' ' -f 1 | sort
}

# remember: what `runs` compares with.
remember() {
    readlink /proc/1/exe > /run/manager
    up > /run/up
    cat /run/up
}

# runs GENERATION: that the switch to it left the machine whole and
# open to its administrator.
runs() {
    test "$(cat /etc/test-generation)" = "$1"
    test "$(readlink /run/current-system)" = "$(system_of "$1")"
    systemctl --failed --no-legend --plain | tee /tmp/failed
    test ! -s /tmp/failed
    systemctl is-active sshd nginx dhcpcd nscd dbus systemd-logind systemd-udevd multi-user.target
    admin cat /etc/test-generation | grep -qx "$1"
    # All that was up before is up again, but for what only Epitaph has. The
    # switch does not wait until epitaph-confirm has passed its checks.
    only='^$'
    [ "$1" != plain ] || only='^(epitaph-confirm|epitaph-watch|nftables|register-nix-paths|systemd-tmpfiles-setup.*|systemd-zram-setup@zram0)\.service$'
    for _ in $(seq 100); do
        up | comm -13 - /run/up | { grep -Ev -e "$only" || :; } | tee /tmp/missing
        [ -s /tmp/missing ] || break
        sleep 0.2
    done
    test ! -s /tmp/missing
    # The firewall is that of the generation, and no other is left.
    nft list tables
    if [ "$1" = plain ]; then
        # To leave Epitaph is no crash.
        test "$(cat /var/lib/epitaph/crashes)" = 0
        iptables -C INPUT -j nixos-fw
        iptables -S nixos-fw | grep -q 'dport 22 '
        fails nft list table inet nixos-fw
    else
        # A switch between two generations of Epitaph does not confirm again.
        [ "$1" != one ] || test "$(cat /var/lib/epitaph/crashes)" = 1
        nft list table inet nixos-fw | grep -q 'dport'
        # NixOS leaves the chain, but nothing goes there.
        fails iptables -C INPUT -j nixos-fw
    fi
    test "$(cat /proc/sys/kernel/epitaph_trial)" = 0
    test "$(readlink /proc/1/exe)" = "$(cat /run/manager)"
}

# archived WORDS: that systemd put what the kernel before this one said last
# from the firmware's variables onto the disk.
archived() {
    systemctl show --property Result,ExecMainStatus systemd-pstore | tee /tmp/said
    printf 'Result=success\nExecMainStatus=0\n' | sort | cmp - <(sort /tmp/said)
    find /var/lib/systemd/pstore -name dmesg.txt -exec grep -h "$1" {} + | grep -q .
    test -z "$(ls /sys/fs/pstore)"
}

# After a boot that failed: the host measures until it has sshd's greeting, and
# has to get there before the step ends. sshd logs that it cannot read the reply.
answered() {
    until journalctl --no-pager -b -t sshd -t sshd-session | grep -q ': invalid format'; do
        sleep 0.1
    done
}

# prefers KIND: which system the next start is.
prefers() {
    case $1 in
        nixos) fails grep '^preferred' /boot/loader/loader.conf ;;
        epitaph)
            chosen=$(sed -n 's/^preferred //p' /boot/loader/loader.conf)
            test "$chosen" = "$(cat /var/lib/epitaph/chosen)"
            # One file, with a try.
            ls "$entries/${chosen%.conf}"* | tee /tmp/files
            test "$(wc -l < /tmp/files)" = 1
            grep -q '+1\(-[0-9]*\)\?\.conf$' /tmp/files
            ;;
    esac
    grep '^default \(epitaph-\)\?nixos-' /boot/loader/loader.conf
}

# falls_back GENERATION: that a boot of Epitaph that fails leads to its NixOS.
falls_back() {
    system=$(readlink "$test/systems/$1")
    epitaph-installed status | tee /tmp/status
    grep -A 1 '^falls back:' /tmp/status | grep -qx " *$system"
    test "$(readlink /nix/var/nix/gcroots/epitaph-nixos)" = "$system"
    entry=$(sed -n 's/^default //p' /boot/loader/loader.conf)
    grep -q "init=$system/init " "$entries/$entry"
}

# links SYSTEM: what tools compare to tell whether a restart is due.
links() {
    for name in initrd kernel kernel-modules; do
        test -e "$1/$name"
        readlink "$1/$name"
    done
}

# upgrade GENERATION: system.autoUpgrade to it. /run/upgraded then has what it
# had nixos-rebuild do.
upgrade() {
    echo "$1" > /run/upgrade
    rm -f /run/upgraded
    systemctl start nixos-upgrade
    cat /run/upgraded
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
        if grep -qx enter /etc/installed-life; then
            system=$(readlink $test/systems/alone)
            fails "$system/bin/switch-to-configuration" switch > /tmp/switch 2>&1
            grep 'the machine runs Linux' /tmp/switch
            test "$(cat /etc/test-generation)" = plain
        fi
        ssh-keygen -q -t ed25519 -N "" -f $test/key
        install -D -m 600 $test/key.pub /root/.ssh/authorized_keys
        with=one
        ! grep -Eqx 'strict|waits' /etc/installed-life || with=$(cat /etc/installed-life)
        to $with switch
        test "$(cat /etc/test-generation)" = $with
        # Nothing is known of the firmware yet, so NixOS stays the default.
        fails grep preferred /boot/loader/loader.conf
        # Epitaph starts once, unless the machine goes back before that.
        test -e $once
        if grep -qx first /etc/installed-life; then
            to plain switch
            test ! -e $once
            to $with switch
            test -e $once
        fi
        ls $entries/epitaph-*+1*.conf
        next "$(cat /etc/installed-life)"
        ;;
    first)
        started epitaph one
        confirmed
        logged install linux
        checks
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
        # The NixOS of `two` has not started yet.
        falls_back one
        # The kernel is the same, so an upgrade does not restart the machine.
        links /run/booted-system > /tmp/booted
        links /run/current-system | cmp - /tmp/booted
        grep -q "\"$(readlink /run/booted-system/kernel)\"" "$(readlink $test/systems/one)/epitaph-boot.json"
        upgrade two
        test "$(paste -sd ' ' /run/upgraded)" = "boot switch"
        test ! -e /run/systemd/shutdown/scheduled
        next second
        ;;
    second)
        started epitaph two
        confirmed
        next crashed
        echo "installed: the last words before the crash"
        crash
        ;;
    crashed)
        # A boot that was good starts Epitaph again, however it ends.
        started epitaph two
        confirmed
        test "$(cat /var/lib/epitaph/crashes)" = 2
        journalctl --no-pager -b -1 -o cat | tail -n 20 | tee /tmp/last
        grep -q "^installed: the last words before the crash" /tmp/last
        archived 'Epitaph panic: a crash'
        next deaf
        ;;
    deaf)
        # A shutdown forgave the crash.
        started epitaph two
        confirmed
        test "$(cat /var/lib/epitaph/crashes)" = 1
        systemctl stop sshd
        next unheard
        # The machine restarts without this.
        exit 0
        ;;
    unheard)
        started epitaph two
        confirmed
        test "$(cat /var/lib/epitaph/crashes)" = 2
        journalctl --no-pager -b -1 -u epitaph-watch -o cat | tee /tmp/watch
        grep -q '^this restarts the machine' /tmp/watch
        # Without the firmware, `systemctl kexec` starts what the firmware
        # would start by itself.
        to one boot
        test "$(cat /sys/kernel/kexec_loaded)" = 0
        chosen=$(cat /var/lib/epitaph/chosen)
        ls "$entries/${chosen%.conf}+1"*.conf > $test/armed
        cat $test/armed
        # If the service manager refuses, no kernel stays for a restart. The
        # directory comes before /etc, where NixOS has the target.
        mkdir -p /run/systemd/system.control
        ln -s /dev/null /run/systemd/system.control/kexec.target
        systemctl daemon-reload
        if systemctl kexec; then
            exit 1
        fi
        test "$(cat /sys/kernel/kexec_loaded)" = 0
        rm /run/systemd/system.control/kexec.target
        systemctl daemon-reload
        next jumped
        systemctl --no-block kexec
        exit 0
        ;;
    jumped)
        started epitaph one
        confirmed
        grep -qw epitaph.kexec /proc/cmdline
        # systemd-boot took no try, so the name of the entry is the same.
        chosen=$(cat /var/lib/epitaph/chosen)
        ls "$entries/${chosen%.conf}"*.conf | cmp - $test/armed
        to two switch
        # The host picks the newest NixOS from the menu of the next boot.
        sed -i 's/^timeout .*/timeout menu-force/' /boot/loader/loader.conf
        grep -q '^timeout menu-force' /boot/loader/loader.conf
        next menu
        ;;
    menu)
        # The switch on Epitaph made the generation for both systems.
        started linux two
        logged first epitaph
        logged crashed epitaph
        # Once it has passed its checks, the machine would return to it.
        for _ in $(seq 100); do
            ! grep -q "/$(basename "$(readlink $test/systems/two)")\"" /var/lib/epitaph/nixos || break
            sleep 0.2
        done
        falls_back two
        # The power went while NixOS wrote its configuration.
        : > /boot/loader/loader.tmp
        to one boot
        next written
        ;;
    written)
        started epitaph one
        confirmed
        next end
        away poweroff
        ;;

    # The life in which boots end at once, after one that was confirmed.
    good)
        # A boot that was confirmed before is no reason to start Epitaph again
        # after one that was not.
        started epitaph one
        confirmed
        to exits boot
        # The NixOS of `exits` has not started yet.
        falls_back one
        next exits
        ;;
    exits)
        started linux one
        answered
        logged good epitaph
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
        answered
        ls "$entries/$(basename "$(cat /var/lib/epitaph/chosen)" .conf)+0-2.conf"
        to panics boot
        next panics
        ;;
    panics)
        started linux panics
        answered
        archived 'Epitaph panic: a crash'
        next stays
        ;;
    stays)
        # NixOS stays until the next switch.
        started linux panics
        next end
        away poweroff
        ;;

    # The life whose first boots come up in part, before one was ever confirmed.
    waits)
        started linux waits
        answered
        to unmounted boot
        next unmounted
        ;;
    unmounted)
        started linux unmounted
        answered
        # It is still not known whether the firmware counts.
        test ! -e /var/lib/epitaph/counts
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
        away poweroff
        ;;

    # The life in which Epitaph leaves the configuration and comes back.
    leave)
        started epitaph one
        confirmed
        remember
        # `test` leaves the boot loader alone.
        cp /boot/loader/loader.conf /tmp/loader.conf
        to plain test
        runs plain
        cmp /tmp/loader.conf /boot/loader/loader.conf
        to one test
        runs one
        cmp /tmp/loader.conf /boot/loader/loader.conf
        # What a deployment does whose module is gone, and then its rollback.
        to plain switch
        runs plain
        prefers nixos
        to one switch
        runs one
        prefers epitaph
        to plain switch
        runs plain
        prefers nixos
        to one boot
        prefers epitaph
        to plain boot
        prefers nixos
        next left
        crash
        ;;
    left)
        started linux plain
        prefers nixos
        next stayed
        ;;
    stayed)
        started linux plain
        to one switch
        test "$(cat /etc/test-generation)" = one
        prefers epitaph
        next returned
        ;;
    returned)
        started epitaph one
        confirmed
        remember
        cat /proc/uptime
        # Another release waits for the next start.
        to newer switch
        runs newer
        prefers epitaph
        test "$(readlink /run/current-system/kernel)" != "$(readlink /run/booted-system/kernel)"
        test "$(readlink /run/current-system/initrd)" != "$(readlink /run/booted-system/initrd)"
        upgrade newer
        test "$(cat /run/upgraded)" = boot
        test -e /run/systemd/shutdown/scheduled
        next newer
        # The upgrade restarts the machine after a minute.
        exit 0
        ;;
    newer)
        started epitaph newer
        confirmed
        remember
        # Nothing but the machine's way back holds the NixOS of `one`.
        falls_back one
        nix-env -p $profile --delete-generations old
        to hangs switch
        falls_back one
        grep '^default epitaph-nixos-' /boot/loader/loader.conf
        fails grep -l "init=$(readlink $test/systems/one)/init" $entries/nixos-*
        nix-store --gc --print-dead > /tmp/dead
        fails grep -qx "$(readlink $test/systems/one)" /tmp/dead
        test "$(cat /etc/test-generation)" = hangs
        test "$(readlink /proc/1/exe)" = "$(cat /run/manager)"
        prefers epitaph
        next hung
        ;;
    hung)
        # The NixOS of `hangs` has never started. This one has an entry and a
        # kernel of its own, as its generation is gone.
        started linux one
        answered
        falls_back one
        grep -A 1 '^installed: ' /tmp/status | grep -q 'its boot failed'
        test "$(readlink -f $profile)" = "$(readlink $test/systems/hangs)"
        next end
        away poweroff
        ;;

    # The life with other kernels under the running services.
    onward)
        started epitaph one
        confirmed
        remember
        runs_already
        # The unit looks as well, as a switch may come in between.
        systemctl start epitaph-next-kernel
        cmp /run/epitaph/next-kernel.log /tmp/wanted
        # The same kernel without a watchdog, whose units do not even run.
        to two boot
        runs_already 'no epitaph.watchdog=300'
        # The entry of a generation whose units do not run.
        to newer boot
        for how in look start; do
            refused 'and the units that run are of ' epitaph-next-kernel $how
            # Nothing has to end for that.
            if grep 'End what is named here' /tmp/said; then exit 1; fi
        done
        to newer switch
        remember
        # A session with a file that no kernel takes from another.
        admin 'exec sleep 1000 3< /dev/vcs1' &
        until pgrep -x sleep -a | grep -q ' 1000$'; do sleep 0.1; done
        for how in look start; do
            refused '^ *session-.*\.scope: ' epitaph-next-kernel $how
            grep 'End what is named here' /tmp/said
        done
        pkill -f '^sleep 1000$'
        wait $! || :
        # A file that is no kernel.
        chosen=$(cat /var/lib/epitaph/chosen)
        file=/boot$(sed -n 's/^options .*epitaph.kernel=\([^ ]*\).*/\1/p' "$entries/${chosen%.conf}+1"*.conf)
        cp "$file" /tmp/kernel
        echo none > "$file"
        refused 'kernel ELF' epitaph-next-kernel start
        cp /tmp/kernel "$file"
        # Somebody kills the change while a unit stops for it, one with a file
        # that no kernel takes from another.
        sleep=$(command -v sleep)
        slow=/run/systemd/system/slow.service
        cat > $slow <<EOF
[Service]
ExecStart=$BASH -c 'exec $sleep infinity 3< /dev/vcs1'
ExecStop=$sleep 5
EOF
        systemctl daemon-reload
        systemctl start slow
        remember
        systemctl --no-block start epitaph-next-kernel
        until [ "$(systemctl is-active slow)" = deactivating ]; do sleep 0.1; done
        systemctl kill -s KILL epitaph-next-kernel
        until systemctl is-failed epitaph-next-kernel; do sleep 0.1; done
        systemctl reset-failed epitaph-next-kernel
        test "$(cat /sys/kernel/kexec_loaded)" = 0
        whole
        sed -i '/^ExecStop=/d' $slow
        systemctl daemon-reload
        systemctl stop slow
        rm $slow
        systemctl daemon-reload
        remember

        # A connection that stays, by the address that others have.
        coproc admin 'while read -r word; do echo "$word again"; done'
        echo before >&"${COPROC[1]}"
        read -r word <&"${COPROC[0]}"
        test "$word" = "before again"
        ls $entries > /tmp/entries
        onward newer
        echo after >&"${COPROC[1]}"
        read -r word <&"${COPROC[0]}"
        test "$word" = "after again"
        admin cat /etc/test-generation | grep -qx newer
        for _ in $(seq 300); do
            [ "$(cat /proc/sys/kernel/epitaph_trial)" != 0 ] || break
            sleep 0.2
        done
        confirmed
        whole
        # The last boot ended in order. The firmware had no part in this one.
        test "$(cat /var/lib/epitaph/crashes)" = 1
        ls $entries | cmp - /tmp/entries
        systemctl --failed --no-legend --plain | tee /tmp/failed
        test ! -s /tmp/failed
        runs_already

        # The next one crashes before anybody has confirmed it.
        : > /run/hold
        onward newer --again
        held
        for how in look 'start --again'; do
            # shellcheck disable=SC2086
            if epitaph-next-kernel $how > /tmp/said 2>&1; then exit 1; fi
            grep 'nobody has confirmed' /tmp/said
        done
        next again
        crash
        ;;
    again)
        # The firmware starts the same entry, which had its try left.
        started epitaph newer
        confirmed
        test "$(cat /var/lib/epitaph/crashes)" = 1
        # The kernel of a switch starts by itself once that is over. This one
        # takes a while, as a unit stops for it.
        sleep=$(command -v sleep)
        slow=/run/systemd/system/slow.service
        cat > $slow <<EOF
[Service]
ExecStart=$BASH -c 'exec $sleep infinity 3< /dev/vcs1'
ExecStop=$sleep 5
EOF
        systemctl daemon-reload
        systemctl start slow
        to follows switch
        has_kernel_of newer
        mains | tee /tmp/mains
        until [ "$(systemctl is-active slow)" = deactivating ]; do sleep 0.1; done
        # The next switch waits for it, and has a kernel of its own.
        to overtakes switch
        grep 'waiting for the end of another switch or of a change' /tmp/switch
        has_kernel_of follows
        until has_kernel_of overtakes; do sleep 0.1; done
        until [ "$(follower ActiveState)" = inactive ]; do sleep 0.1; done
        test "$(follower Result)" = success
        mains | cmp - /tmp/mains
        test "$(readlink /run/booted-system)" = "$(readlink /run/current-system)"
        systemctl is-active slow
        systemctl stop slow
        rm $slow
        systemctl daemon-reload
        until [ "$(cat /proc/sys/kernel/epitaph_trial)" = 0 ]; do sleep 0.1; done
        confirmed
        until systemctl is-active epitaph-confirm; do sleep 0.1; done
        systemctl --failed --no-legend --plain | tee /tmp/failed
        test ! -s /tmp/failed
        remember

        # The same switch again has no other kernel, and a test starts none.
        last=$(follower InvocationID)
        to overtakes switch
        until [ "$(follower InvocationID)" != "$last" ]; do sleep 0.1; done
        until [ "$(follower ActiveState)" = inactive ]; do sleep 0.1; done
        test "$(follower Result)" = success
        follower_said ' runs already\.$'
        last=$(follower InvocationID)
        to follows test
        to overtakes test
        test "$(follower InvocationID)" = "$last"

        # Something is in the way, also at the second try.
        soon=/run/systemd/system/epitaph-next-kernel-on-switch.service.d
        mkdir $soon
        cat > $soon/soon.conf <<EOF
[Service]
ExecStart=
ExecStart=/run/current-system/sw/bin/epitaph-next-kernel switched 1
EOF
        systemctl daemon-reload
        admin 'exec sleep 1000 3< /dev/vcs1' &
        until pgrep -x sleep -a | grep -q ' 1000$'; do sleep 0.1; done
        to follows switch
        until [ "$(follower ActiveState)" = failed ]; do sleep 0.1; done
        follower_said '^The running kernel stays\. One more try follows in 1 s\.$'
        test "$(grep -c '^ *session-.*\.scope: ' /tmp/said)" = 2
        has_kernel_of overtakes
        test "$(cat /sys/kernel/kexec_loaded)" = 0
        whole
        pkill -f '^sleep 1000$'
        wait $! || :
        next last
        ;;
    last)
        # The firmware starts what the last switch chose.
        started epitaph follows
        confirmed
        test "$(cat /var/lib/epitaph/crashes)" = 1
        # A unit as that of an older service manager, which starts a kernel that
        # runs already and leaves the name of the booted system as it was.
        old=/run/systemd/system/epitaph-next-kernel.service.d
        mkdir $old
        cat > $old/old.conf <<EOF
[Service]
ExecStartPre=$(command -v touch) /run/epitaph/next-kernel-again
ExecStartPost=$(command -v ln) -sfn $(readlink /run/booted-system) /run/booted-system
EOF
        systemctl daemon-reload
        runs_already
        to brief switch
        # No check passes from now on.
        : > $test/hold
        onward brief
        held
        next rejected
        # The service manager restarts the machine before the deadline, and the
        # firmware starts the entry for the last time.
        exit 0
        ;;
    rejected)
        started linux one
        answered
        logged last epitaph
        falls_back one
        grep -A 1 '^installed: ' /tmp/status | grep -q 'its boot failed'
        next end
        away poweroff
        ;;

    # The machine that hangs, where no crash may start Epitaph again.
    strict)
        started epitaph strict
        confirmed
        last_try
        runs_already
        # A shutdown gives the entry its try back.
        next frozen
        ;;
    frozen)
        started epitaph strict
        confirmed
        last_try
        next thawed
        freeze
        ;;
    thawed)
        started linux strict
        answered
        falls_back strict
        to strict boot
        next locked
        ;;
    locked)
        started epitaph strict
        confirmed
        last_try
        next unlocked
        lock
        ;;
    unlocked)
        started linux strict
        answered
        next end
        away poweroff
        ;;

    # The life in which Epitaph gets the machine for itself.
    enter)
        started epitaph one
        confirmed
        remember
        system=$(readlink $test/systems/alone)
        # Nothing of Linux comes along.
        for name in kernel initrd kernel-modules; do
            readlink -f "$(readlink $test/systems/plain)/$name" | cut -d / -f 1-4
        done | sort -u > /tmp/linux
        grep -- '-linux-' /tmp/linux
        nix-store --query --requisites "$system" | sort | comm -12 - /tmp/linux | tee /tmp/found
        test ! -s /tmp/found
        to alone switch
        runs alone
        entry_of alone | grep '+1\.conf$'
        grep '^title .*(Epitaph 1\.2\.3)' "$(entry_of alone)"
        # Nothing of the half is left.
        test ! -e /boot/EFI/epitaph
        test ! -e /var/lib/epitaph
        fails ls $entries/epitaph-*
        next lone
        ;;
    lone)
        started epitaph alone
        blessed alone
        test -e /run/host-check
        logged enter epitaph
        grep -qx "preferred $(basename "$(entry_of alone)")" /boot/loader/loader.conf
        runs_already
        # The kernel is the same, so an upgrade does not restart the machine.
        upgrade alone
        test "$(paste -sd ' ' /run/upgraded)" = "boot switch"
        test ! -e /run/systemd/shutdown/scheduled
        next swaps
        crash
        ;;
    swaps)
        # The entry of a boot that was confirmed has no count any more, and its
        # next boots need no check.
        started epitaph alone
        blessed alone
        test ! -e /run/host-check
        archived 'Epitaph panic: a crash'
        remember
        mains | tee /tmp/mains
        to swapped switch
        until has_kernel_of swapped; do sleep 0.1; done
        until [ "$(follower ActiveState)" = inactive ]; do sleep 0.1; done
        test "$(follower Result)" = success
        mains | cmp - /tmp/mains
        test "$(readlink /run/booted-system)" = "$(system_of swapped)"
        until [ "$(cat /proc/sys/kernel/epitaph_trial)" = 0 ]; do sleep 0.1; done
        until systemctl is-active epitaph-confirm; do sleep 0.1; done
        test -e /run/host-check
        systemctl --failed --no-legend --plain | tee /tmp/failed
        test ! -s /tmp/failed
        whole
        runs_already
        # The firmware has not started it yet.
        entry_of swapped | grep '+1\.conf$'
        to rejected boot
        next spared
        ;;
    spared)
        # The newest generation with a try left.
        started epitaph swapped
        answered
        blessed swapped
        test -e /run/host-check
        logged swaps epitaph
        entry_of rejected | grep '+0-1\.conf$'
        # systemd-boot passes over the entry that comes first.
        fails epitaph-next-kernel look > /tmp/said 2>&1
        grep "set-oneshot $(basename "$(entry_of rejected)" +0-1.conf)\.conf" /tmp/said
        # The same generation again gets no other try by itself.
        to rejected boot
        grep "bootctl set-oneshot $(basename "$(entry_of rejected)" +0-1.conf)\.conf" /tmp/switch
        entry_of rejected | grep '+0-1\.conf$'
        # Beside NixOS Epitaph begins as on the first day.
        to one switch
        test "$(cat /etc/test-generation)" = one
        fails grep preferred /boot/loader/loader.conf
        test -e $once
        next beside
        ;;
    beside)
        started epitaph one
        confirmed
        next end
        away poweroff
        ;;
    *) false ;;
esac
away reboot
