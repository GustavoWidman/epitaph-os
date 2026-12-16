#!/bin/sh
# liburing-tests <test>...: runs tests of liburing, four at a time and each in
# a directory and a network of its own, as some take the same port, prints what
# those that fail said, and fails if any does. One that fails, rather than
# hangs, runs once more when the others are done, as many measure time.
set -eu
here=$(dirname "$(readlink -f "$0")")
# A test that takes longer hangs, unless QEMU makes up the CPUs.
limit=15
if grep -qw emulated /proc/cmdline; then
    limit=60
fi

# one <results> <test>: status 77 is a test that has nothing to do here.
one() {
    local dir=$(mktemp -d) status=0
    cd "$dir"
    # Some run it, by a path from where they are.
    ln -s "$here/exec-target.t" .
    timeout -s KILL "$limit" unshare --net sh -c 'ip link set lo up && exec "$0"' "$here/$2.t" \
        > "$1/$2.log" 2>&1 < /dev/null || status=$?
    cd /
    rm -rf "$dir"
    case $status in
    0 | 77) rm "$1/$2.log" ;;
    *) echo $status > "$1/$2.status" ;;
    esac
}
if [ "$1" = --one ]; then
    shift
    one "$@"
    exit
fi

results=$(mktemp -d)
trap 'rm -rf "$results"' EXIT
printf '%s\n' "$@" | xargs -P 4 -n 1 "$0" --one "$results"
failed=
for status in "$results"/*.status; do
    [ -e "$status" ] || break
    name=$(basename "$status" .status)
    if [ "$(cat "$status")" != 137 ]; then
        echo "again: $name, which said $(tail -n 5 "$results/$name.log")"
        rm "$status"
        one "$results" "$name"
    fi
    if [ -e "$status" ]; then
        echo "$name ended with $(cat "$status"): $(tail -n 5 "$results/$name.log")"
        failed="$failed $name"
    fi
done
[ -z "$failed" ] || { echo "failed:$failed"; exit 1; }
