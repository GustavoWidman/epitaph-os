# One UDP echo in a transient unit. Both counters include the IP and UDP headers.
PATH=$PATH:/run/current-system/sw/bin
set -eu
unit=ip-accounting.service
socat UDP4-RECVFROM:23457,bind=127.0.0.1 EXEC:cat &
echo_pid=$!
trap 'kill "$echo_pid" 2>/dev/null || true; systemctl stop "$unit" || true' EXIT
for _ in $(seq 50); do
    grep -q ':5BA1 ' /proc/net/udp && break
    sleep .02
done

systemd-run --quiet --unit="$unit" --property=Type=oneshot --remain-after-exit \
    --property=IPAddressDeny=any --property=IPAddressAllow=localhost --property=IPAccounting=yes \
    "$(command -v bash)" -ec '
        export LC_ALL=C
        exec 4<>/dev/udp/10.0.2.2/53
        if error=$(echo blocked 2>&1 >&4); then exit 1; fi
        case "$error" in *"Operation not permitted"*) ;; *) echo "$error"; exit 1;; esac
        exec 3<>/dev/udp/127.0.0.1/23457
        printf p >&3
        read -r -N 1 -t 2 reply <&3
        test "$reply" = p
    ' || { journalctl -b -u "$unit" --no-pager; exit 1; }
for direction in IPIngress IPEgress; do
    test "$(systemctl show "$unit" -p "${direction}Packets" --value)" = 1
    test "$(systemctl show "$unit" -p "${direction}Bytes" --value)" = 29
done
