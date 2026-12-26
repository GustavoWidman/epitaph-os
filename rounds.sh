#!/bin/bash
# rounds.sh ARCH is|before|faults: ten boots of each kind, five of them beside
# four loops that keep the CPUs of the runner busy.
set -u
arch=$1
slept=ktest::sched::waits_for_one_that_slept
sends="ktest::sched::stolen_time ktest::net::sender_goes_first"
ten() {
    name=$1; shift
    local loads=()
    for n in 1 2 3 4 5 6 7 8 9 10; do
        if [ "$n" = 6 ]; then for _ in 1 2 3 4; do (while :; do :; done) & loads+=($!); done; fi
        touch mark
        cargo xtask test "$@" --arch "$arch" --kernel epitaph --cpus 4 > out.txt 2>&1
        code=$?
        busy=$([ "$n" -ge 6 ] && echo busy || echo free)
        find build -name "*boot-ktest*.log" -newer mark -exec cat {} + | grep -ahoE 'DIAG.*' | sed "s/^/## $name $n $busy /"
        echo "## $name $n $busy exit $code $(grep -aE '^FAIL|^error\[|^error:' out.txt | sort -u | cut -c1-150 | tr '\n' ';')"
    done
    kill "${loads[@]}"; wait "${loads[@]}" 2> /dev/null
}
case $2 in
    is) ten as-is $slept $sends ;;
    before) git apply old.patch || exit 1; ten before $slept $sends ;;
    faults)
        sed -i '/&& current.busy.load(Ordering::Relaxed)/d' crates/kernel/src/sched/mod.rs
        git diff --stat | tail -n 1
        ten busy-or-not $slept
        git checkout -q crates
        sed -i 's/if gives {/if gives \&\& false {/' crates/kernel/src/inet/mod.rs
        git diff --stat | tail -n 1
        ten packet-gives-nothing $sends ;;
esac
