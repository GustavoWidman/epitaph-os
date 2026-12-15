# Read by every script of the suite.
set -eu
exec 2>&1
PATH=/nix/profile/bin:/bin:/sbin
HOME=/root
TARGET=/libexec/debug/target
export PATH HOME TARGET
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT
fail() { echo "$*"; exit 1; }
# has <file> <pattern>...: fails unless the file has a line for each.
has() {
    local file=$1
    shift
    for pattern; do
        grep -qE -e "$pattern" $file || fail "no '$pattern' in: $(cat $file)"
    done
}
# debug <argument>...: gdb with no questions asked and no files of its own.
debug() { gdb -nx -batch -iex "set debuginfod enabled off" "$@"; }
