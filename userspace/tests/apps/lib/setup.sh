# Read by every script of the suite.
set -eu
exec 2>&1
if test -x /libexec/apps/install; then
    /libexec/apps/install
    export EPITAPH_TRANSLATE_LOG=1
fi
PATH=/nix/profile/bin:/bin:/sbin
HOME=/root
export PATH HOME
fail() { echo "$*"; exit 1; }
# until_ <command>: waits until it succeeds. The runner ends a test that
# waits for too long.
until_() {
    until "$@" > /dev/null 2>&1; do sleep 0.05; done
}
# bench <name> <command>: says how long it takes, in milliseconds.
bench() {
    local name=$1 start=$(date +%s%N)
    shift
    "$@"
    echo "bench $name $((($(date +%s%N) - start) / 1000000)) ms" > /dev/console
}
