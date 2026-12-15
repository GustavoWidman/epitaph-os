# A position-independent program, its heap, the libraries it loads and its
# stack are at other addresses in every run, and with a stack of any size it
# finds room for them.
PATH=/nix/profile/bin:/bin
set -e

runs=8
places() {
    for _ in $(seq $runs); do
        python3 -c '
import re, sys
maps = open("/proc/self/maps").read()
first = lambda part: re.search(rf"^(\w+)-.*{part}", maps, re.M)[1]
print(*map(first, ["python3", r"\[heap\]", r"libc\.so", r"\[stack\]"]))'
    done
}

places >/tmp/places
for part in 1 2 3 4; do
    different=$(cut -d' ' -f$part /tmp/places | sort -u | wc -l)
    if [ "$different" -lt $((runs - 1)) ]; then
        echo "part $part has $different places in $runs runs:"
        cat /tmp/places
        exit 1
    fi
done

for limit in 256 1048576 unlimited; do
    (ulimit -Ss $limit && python3 -c 'import json, socket; print("ran")') | grep -qx ran
done
