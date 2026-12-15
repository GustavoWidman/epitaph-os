# The programs that show and change IPC objects, the priority of I/O and the
# kernel's log, as busybox has them.
fail() { echo "$1" >&2; exit 1; }
for applet in dmesg ionice ipcrm ipcs; do
    command -v "$applet" >/dev/null || { echo "busybox has no $applet" >&2; exit 77; }
done

out=$(ipcs) || fail "ipcs failed"
for title in "Shared Memory Segments" "Semaphore Arrays" "Message Queues"; do
    echo "$out" | grep -q "$title" || fail "ipcs shows no $title: $out"
done
ipcrm -q 12345 2>/dev/null && fail "ipcrm removed a queue there is not"

out=$(ionice -c 2 -n 3 ionice) || fail "ionice -c 2 -n 3 failed"
[ "$out" = "best-effort: prio 3" ] || fail "ionice -c 2 -n 3 gave: $out"

dmesg | grep -q '^\[ *[0-9]*\.[0-9]*\] .' || fail "dmesg shows: $(dmesg | head -n 3)"
