#!/bin/sh
# ltp-tests [name ...] reads exceptions on stdin. Only the release lists
# supply commands and arguments.
set -eu
set -f
if [ "${1-}" = --one ] && [ -n "${LTPROOT-}" ]; then
    set -- $2
    name=$1
    shift
    dir=$(mktemp -d)
    chmod 1777 "$dir"
    cd "$dir"
    export TMPDIR=$dir
    log=$dir/output
    status=0
    # The namespace's init takes the entire test with it, even children
    # that have made their own process group.
    timeout -s KILL 4 unshare --pid --fork --kill-child --mount-proc --ipc --uts \
        sh -ec 'mount -t tmpfs -o mode=1777 none /dev/shm; "$@" & wait $!' sh "$@" \
        < /dev/null > "$log" 2>&1 || status=$?
    case $status in
    0) result=PASS ;;
    32) result=SKIP ;;
    137) result=TIMEOUT ;;
    *) result=FAIL ;;
    esac
    detail=
    if [ "$status" != 0 ]; then
        # A case can skip optional features before it reaches the failure.
        detail=$(awk -v status="$status" '
            /TFAIL|TBROK|TWARN/ && !error {error=last " " $0}
            /TCONF/ && !skip {skip=$0}
            NF && $0 != "Killed" {last=$0}
            END {
                if (status == 137 && !index(error,last)) error=error " " last
                print substr(error ? error : (skip ? skip : last),1,900)
            }' "$log" | tr -d '\r')
    fi
    printf 'ltp %s %s %s %s\n' "$name" "$result" "$status" "$detail" > /dev/console
    cd /
    rm -rf "$dir"
    exit "$((status != 0))"
fi

LTPROOT=$(dirname "$(dirname "$(readlink -f "$0")")")
# Without a configuration to read, what a test needs shows when it runs.
[ -e /proc/config.gz ] || export KCONFIG_SKIP_CHECK=1
export LTPROOT PATH="$LTPROOT/testcases/bin:$PATH" LTP_COLORIZE_OUTPUT=0
list=$(mktemp)
trap 'rm -f "$list"' EXIT
awk -v names="$*" '
    BEGIN { n=split(names, a); for (i=1; i<=n; i++) wanted[a[i]]=1 }
    !NF || /^#/ {next}
    FILENAME=="-" { for (i=1; i<=NF; i++) skip[$i]=1; next }
    (n ? ($1 in wanted) : !($1 in skip)) { print; delete wanted[$1] }
    END { for (name in wanted) { print "unknown LTP test " name > "/dev/stderr"; bad=1 }; exit bad }
' - "$LTPROOT"/runtest/syscalls "$LTPROOT"/runtest/pty \
    "$LTPROOT"/runtest/watchqueue "$LTPROOT"/runtest/fcntl-locktests > "$list"
[ -s "$list" ]
tr '\n' '\0' < "$list" | xargs -0 -P 4 -n 1 "$0" --one
