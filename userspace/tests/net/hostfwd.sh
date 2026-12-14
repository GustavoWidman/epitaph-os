# python3's http.server listens on the port QEMU forwards a host port to.
# Once it answers, the test says so on the console, xtask GETs its page
# through the forwarded port `hostfwd_requests` times and then GETs
# `hostfwd_done`, and the server must have seen every request. xtask
# reports its side as `net::hostfwd_host`.
PATH=/nix/profile/bin:/bin
. /etc/test-net
fail() { echo "$*" >&2; exit 1; }
dir=/tmp/hostfwd
log=/tmp/hostfwd.log
mkdir -p "$dir"
cp /etc/test-net "$dir${hostfwd_page}"
python3 -u -m http.server "$guest_port" --bind 0.0.0.0 --directory "$dir" 2> "$log" &
server=$!
trap 'kill $server 2>/dev/null; wait $server 2>/dev/null; rm -rf "$dir" "$log"' EXIT

tries=100
until curl -s -o /dev/null "http://127.0.0.1:$guest_port/"; do
    tries=$((tries - 1))
    [ "$tries" -gt 0 ] || fail "http.server did not answer on port $guest_port: $(cat "$log")"
    sleep 0.05
done
echo "$hostfwd_ready" > /dev/console

# Wait for xtask until 2 s before the runner's deadline.
read -r deadline_ms < /etc/test-deadline-ms
tries=$(( (deadline_ms - 2000) / 100 ))
until grep -q "\"GET $hostfwd_done " "$log"; do
    tries=$((tries - 1))
    [ "$tries" -gt 0 ] || fail "xtask never asked for $hostfwd_done; the server saw $(grep -c "\"GET $hostfwd_page " "$log") requests"
    sleep 0.1
done
got=$(grep -c "\"GET $hostfwd_page " "$log")
[ "$got" -eq "$hostfwd_requests" ] || fail "the server saw $got requests for $hostfwd_page, xtask made $hostfwd_requests"
