# Generators run at boot and at each reload: Quadlet's and the configuration's
# own, and what becomes of one that is masked, fails or hangs.
set -eu
PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
mine=/run/systemd/system-generators
quadlets=/run/containers/systemd
ours=
case $(readlink /proc/1/exe) in */systemd) ;; *) ours=1 ;; esac

leave() {
    systemctl stop generated-later.service 2> /dev/null || true
    systemctl unset-environment EPITAPH_GENERATOR_TIMEOUT
    rm -rf "$mine" "$quadlets" /run/generators-test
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
# The runner keeps all of it in the boot's log.
told() {
    journalctl -b --no-pager -o short-monotonic |
        grep -E 'podman|conmon|crun|netavark' | tail -n 40
    systemctl status --no-pager "$1" || true
    journalctl -b --no-pager -o short-monotonic -u "$1" | tail -n 100
    exit 1
}
logged() { journalctl -b --no-pager | grep -q -- "$1" || { echo "not in the journal: $1"; exit 1; }; }

# At boot: a container of a local image, and the configuration's generator.
for _ in $(seq 3000); do
    [ "$(show ActiveState generated-boot.service)" = activating ] || break
    sleep 0.1
done
systemctl is-active --quiet generated-boot.service || told generated-boot.service
check "the container" "$(podman ps --filter name=systemd-generated-boot --format '{{.Names}}')" \
    systemd-generated-boot
check "the generator's unit" "$(show ActiveState tested-generator.service)" active
said=/run/tested-generator
grep -qx SYSTEMD_SCOPE=system $said
grep -qx SYSTEMD_IN_INITRD=0 $said
grep -qx "SYSTEMD_ARCHITECTURE=$(uname -m | sed 's/x86_64/x86-64/; s/aarch64/arm64/')" $said
grep -q '^SYSTEMD_VIRTUALIZATION=vm:' $said
grep -q '^SYSTEMD_FIRST_BOOT=' $said
grep -q '^PATH=.*-hello-' $said
grep -qx "TESTED=from the configuration" $said
grep -qx read-only $said
test ! -e /tmp/tested-generator

# The generators of that reload began with what those of the boot had.
had=/run/tested-generator
check "the process at a reload" "$(cat $had-process)" "$(cat $had-boot)"
check "the variables at a reload" "$(grep -v '^SYSTEMD_EXEC_PID=' $had | sort)" \
    "$(grep -v '^SYSTEMD_EXEC_PID=' $had-environment | sort)"
# The hard limit of the open files is the manager's own, which is more under
# systemd.
hard=${ours:+524288 }
for line in 'SigBlk:.0000000000000000' 'SigIgn:.0000000000000000' "Max open files  *1024  *$hard" \
    'tty 0 nice 0 policy 0' 'oom 0 umask 0022' 'descriptors 0 1 2 3 $'; do
    grep -q "^$line" $had-boot || { echo "not so: $line"; cat $had-boot; exit 1; }
done

# Added later.
mkdir -p $quadlets
sed 's/^WantedBy=.*//' /etc/containers/systemd/generated-boot.container \
    > $quadlets/generated-later.container
systemctl daemon-reload
systemctl start generated-later.service || told generated-later.service
systemctl is-active --quiet generated-later.service || told generated-later.service

# A mask. The unit of the masked generator is stopped first: Epitaph keeps the
# settings of one that runs when its files are gone.
systemctl stop tested-generator.service
mkdir -p $mine
ln -s /dev/null $mine/tested
rm $said
systemctl daemon-reload
test ! -e $said
check "the masked generator's unit" "$(show LoadState tested-generator.service)" not-found
rm $mine/tested
systemctl daemon-reload
test -e $said

# A generator that fails keeps what it wrote, and stops nothing else.
mkdir -p /run/generators-test
cat > $mine/failing <<SCRIPT
#!/bin/sh
printf '[Service]\nExecStart=/bin/true\n' > "\$1/generators-failed.service"
echo complaint >&2
exit 7
SCRIPT
chmod +x $mine/failing
systemctl daemon-reload
check "the failing generator's unit" "$(show LoadState generators-failed.service)" loaded
# systemd keeps this to its debug log.
if [ -n "$ours" ]; then
    logged 'failing failed with exit status 7'
    logged 'failing: complaint'
fi
rm $mine/failing

# A reload asked for while one runs sees what was written before it.
cat > $mine/slow <<SCRIPT
#!/bin/sh
if [ -e /run/generators-test/second ]; then
    printf '[Service]\nExecStart=/bin/true\n' > "\$1/generators-second.service"
fi
/run/current-system/sw/bin/sleep 2
SCRIPT
chmod +x $mine/slow
systemctl daemon-reload &
first=$!
sleep 0.5
# Epitaph's manager goes on meanwhile, where systemd holds calls.
[ -z "$ours" ] || timeout 1 systemctl is-active --quiet generated-later.service
: > /run/generators-test/second
systemctl daemon-reload
check "what was written between two reloads" "$(show LoadState generators-second.service)" loaded
wait $first
rm $mine/slow

# One that hangs ends at the limit, with all it started.
if [ -n "$ours" ]; then
    cat > $mine/hanging <<SCRIPT
#!/bin/sh
printf '[Service]\nExecStart=/bin/true\n' > "\$1/generators-hung.service"
/run/current-system/sw/bin/setsid /run/current-system/sw/bin/sleep 1000 &
echo \$! > /run/generators-test/child
/run/current-system/sw/bin/sleep 1000
SCRIPT
    chmod +x $mine/hanging
    systemctl set-environment EPITAPH_GENERATOR_TIMEOUT=3
    start=$SECONDS
    systemctl daemon-reload
    test $((SECONDS - start)) -le 10
    check "what the hung generator wrote" "$(show LoadState generators-hung.service)" loaded
    logged 'hanging timed out'
    # The manager takes it in a moment later.
    child=$(cat /run/generators-test/child)
    for _ in $(seq 100); do
        [ -e "/proc/$child" ] || break
        sleep 0.02
    done
    test ! -e "/proc/$child"
fi
