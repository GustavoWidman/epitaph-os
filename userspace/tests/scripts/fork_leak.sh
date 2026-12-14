# Starting a program and reaping it gives back every page the kernel took for
# it. The free memory sysinfo reports must not fall by more than the threshold
# across 400 rounds of /bin/true, measured after a warm-up that fills caches.
# Without a page cache, leaking one 4 KiB page per round loses 1600 KiB and
# one 32 KiB kernel stack per round 12.5 MiB. Free memory on Linux moves by
# several hundred KiB either way over the same rounds.
threshold_kib=1024

free_kib() {
    free | awk '/^Mem:/ { print $4 }'
}

rounds() {
    for i in $(seq 1 "$1"); do /bin/true; done
}

rounds 200
before=$(free_kib)
rounds 400
after=$(free_kib)

[ -n "$before" ] && [ -n "$after" ] || { echo "free gave no free memory:" $(free) >&2; exit 1; }
lost=$((before - after))
echo "free memory before=$before KiB after=$after KiB lost=$lost KiB"
[ "$lost" -le "$threshold_kib" ] || { echo "400 rounds of /bin/true lost $lost KiB, more than $threshold_kib" >&2; exit 1; }
