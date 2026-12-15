# Valkey keeps what it was told, across a crash and a restart from its log.
. /libexec/apps/setup.sh
dir=$(mktemp -d)
cli() { valkey-cli -p 6390 "$@"; }
serve() {
    valkey-server --port 6390 --dir $dir --appendonly yes --save "" >> $dir/log 2>&1 &
    server=$!
    until [ "$(cli ping 2>/dev/null)" = PONG ]; do
        kill -0 $server || fail "the server ended: $(tail -n 5 $dir/log)"
        sleep 0.01
    done
}
serve
cli set key value
kill -KILL $server
wait $server || true
serve
[ "$(cli get key)" = value ] || fail "the key did not come back"
valkey-benchmark -p 6390 -n 100000 -q -t set,get | tr '\r' '\n' | grep "per second" > /dev/console
cli shutdown nosave || true
wait $server || fail "the server ended with $?"
