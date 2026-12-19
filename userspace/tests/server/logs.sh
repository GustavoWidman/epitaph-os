# A saved Vector cursor must find even the entries rotated while it was down.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
word=word$$
query() {
    curl -fsSG http://127.0.0.1:3100/loki/api/v1/query_range \
        --data-urlencode "query={source=\"journal\"} |= \"$word\"" \
        --data-urlencode direction=forward |
        jq -r '.data.result[].values[][1] | fromjson | select(.SYSLOG_IDENTIFIER == "tested").message'
}
await_logs() {
    for _ in $(seq 60); do
        found=$(query) || found=
        if [ "$found" = "$1" ]; then return; fi
        sleep 0.5
    done
    echo "Loki returned $found"
    journalctl -b -u vector -u loki --no-pager -n 20
    exit 1
}
logger -t tested "a line with $word in it"
await_logs "a line with $word in it"
systemctl stop vector
grep -Eq '^s=[0-9a-f]{32};i=[0-9a-f]+;' /var/lib/vector/journal/checkpoint.txt
logger -t tested "paused $word"
journalctl --sync
journalctl --rotate
systemctl start vector
logger -t tested "resumed $word"
await_logs "a line with $word in it
paused $word
resumed $word"
