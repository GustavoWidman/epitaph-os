#!/bin/sh
set -eu
# These compare translations with the CPU that runs them. Under QEMU's
# emulator that CPU is QEMU's model, and the comparisons take longer than
# a test may.
case " $(cat /proc/cmdline) " in
*" emulated "*)
    echo "the CPU is emulated" >&2
    exit 77
    ;;
esac
count=$(cat /bin/vector-count)
# Each process owns its fixed test pages, fault handler and code cache.
# Join all four groups even when one reports a mismatch.
vectors families "$count" &
families=$!
vectors integer &
integer=$!
vectors blocks "$count" &
blocks=$!
(vectors lanes && vectors replay /bin/x86_64.txt "$count") &
replay=$!
status=0
for pid in "$families" "$integer" "$blocks" "$replay"; do
    wait "$pid" || status=1
done
exit "$status"
