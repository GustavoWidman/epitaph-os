# libfuse's own tests, whose example filesystems do most of what the protocol
# has, as root and, with a setuid `fusermount3`, as an ordinary user.
. /libexec/apps/setup.sh
# Everyone may serve files, as udev has it.
chmod 666 /dev/fuse
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT

# part <name> <argument of libfuse-tests>...: runs some of the tests beside the
# others, as most of them only sleep until a timeout is over.
parts=
part() {
    local name=$1
    shift
    libfuse-tests "$@" test/test_examples.py test/test_ctests.py > $dir/$name &
    parts="$parts $name:$!"
}
# CUSE is another device, and the last is in C++, which is not built here.
left_out='not cuse and not passthrough_hp'
part stale -k inval_entry
part programs -k "$left_out and ctests"
part root -k "$left_out and not ctests and not inval_entry"
part user --user user -k "$left_out and (hello or unmount or passthrough_ll)"
failed=
for one in $parts; do
    wait ${one#*:} || failed="$failed ${one%:*}"
    cat $dir/${one%:*}
done
[ -z "$failed" ] || fail "failed:$failed"
