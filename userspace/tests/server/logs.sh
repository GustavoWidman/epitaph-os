# What a program logs goes to the journal, from there with Vector to Loki, and
# is found there.
PATH=$PATH:/run/current-system/sw/bin
word=word$$
logger -t tested "a line with $word in it" || exit 1
tries=0
while :; do
    said=$(curl -sSG http://127.0.0.1:3100/loki/api/v1/query_range \
        --data-urlencode "query={source=\"journal\"} |= \"$word\"")
    found=$(echo "$said" | jq -r '.data.result[].values[][1] | fromjson | select(.SYSLOG_IDENTIFIER == "tested").message')
    [ "$found" = "a line with $word in it" ] && exit 0
    tries=$((tries + 1))
    [ $tries -lt 60 ] || break
    sleep 0.5
done
echo "Loki said: $said"
journalctl -b -u vector -u loki --no-pager -n 20
exit 1
