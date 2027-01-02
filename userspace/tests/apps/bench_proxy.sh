# What one CPU of a reverse proxy does: requests a second, and the time that
# the CPU spends on each, the kernel included. Measures every proxy it finds in
# the PATH: nginx, haproxy, and all programs whose names begin with
# "upstreamer". The settings are those that upstreamer's own benchmark has for
# each, which follow what their vendors document.
#
# With one network card, all of it runs in this machine: the proxy on CPU 1,
# the origin on CPU 3 and the clients on CPUs 0 and 2. With a second card, the
# clients and the origin are on the other side of it (see lib/outside.py), and
# this machine has nothing but the proxy.
#
#   EPITAPH_TIMEOUT_SCALE=4 cargo xtask bench apps::bench_proxy
#
# measures those that EPITAPH_PROXIES_X86_64 and EPITAPH_PROXIES_AARCH64 name,
# which the dev shell sets, and store paths that are added there. The second card
# takes a Linux host with KVM, /dev/net/tun, h2load, ip and python3:
#
#   EPITAPH_TIMEOUT_SCALE=4 unshare -rn userspace/tests/apps/lib/outside.py \
#       cargo xtask bench apps::bench_proxy --cpus 1
. /libexec/apps/setup.sh
dir=$(mktemp -d)
seconds=3
type h2load > /dev/null || fail "no h2load in $PATH"

card=$(ip -o link | sed -n 's/^[0-9]*: \([^:@]*\)[:@].*52:54:00:12:34:57.*/\1/p')
if [ "$card" ]; then
    here=10.9.0.2 origin=10.9.0.1:9000 cpu=0
    [ "$(nproc)" = 1 ] || fail "the proxy behind a card is measured on a machine with one CPU"
    ip addr add $here/24 dev "$card"
    ip link set "$card" up
else
    here=127.0.0.1 origin=127.0.0.1:9000 cpu=1
    [ "$(nproc)" -ge 4 ] || fail "the proxy, the origin and the clients take four CPUs"
    taskset -c 3 /libexec/apps/origin $origin &
fi

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout $dir/key.pem -out $dir/cert.pem 2> /dev/null
cat $dir/cert.pem $dir/key.pem > $dir/both.pem

cat > $dir/upstreamer.toml <<T
version = 1
workers = 1

[[sites]]
name = "plain"
hosts = ["*"]
listen = ["$here:8080"]
routes = [{ proxy = "http://$origin" }]

[[sites]]
name = "tls"
hosts = ["localhost", "*"]
listen = ["$here:8443"]
routes = [{ proxy = "http://$origin" }]
tls = { cert = "$dir/cert.pem", key = "$dir/key.pem", redirectHttp = false, http3 = false }
T

cat > $dir/nginx.conf <<T
daemon off;
user root;
worker_processes 1;
worker_rlimit_nofile 65536;
pid $dir/nginx.pid;
error_log stderr warn;
events { worker_connections 16384; }
http {
    access_log off;
    sendfile on;
    tcp_nopush on;
    keepalive_requests 1000000000;
    keepalive_timeout 75s;
    proxy_max_temp_file_size 0;
    client_body_temp_path $dir/client_body;
    proxy_temp_path $dir/proxy;
    fastcgi_temp_path $dir/fastcgi;
    uwsgi_temp_path $dir/uwsgi;
    scgi_temp_path $dir/scgi;
    ssl_protocols TLSv1.3;
    ssl_certificate $dir/cert.pem;
    ssl_certificate_key $dir/key.pem;
    upstream origin {
        server $origin;
        keepalive 256;
        keepalive_requests 1000000000;
        keepalive_timeout 60s;
    }
    server {
        listen $here:8080 reuseport backlog=4096;
        listen $here:8443 ssl reuseport backlog=4096;
        http2 on;
        location / {
            proxy_pass http://origin;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
T

cat > $dir/haproxy.cfg <<T
global
    nbthread 1
    maxconn 10000
    ssl-default-bind-options ssl-min-ver TLSv1.3
defaults
    mode http
    maxconn 10000
    option http-keep-alive
    timeout connect 5s
    timeout client 75s
    timeout server 75s
    timeout http-request 10s
    timeout http-keep-alive 75s
    default_backend origin
frontend plain
    bind $here:8080 backlog 4096
frontend tls
    bind $here:8443 ssl crt $dir/both.pem alpn h2,http/1.1 backlog 4096
backend origin
    server origin $origin
T

# run <program>: the proxy itself, on its CPU, in place of this shell.
run() {
    case $1 in
        nginx) set -- "$1" -c $dir/nginx.conf ;;
        haproxy) set -- "$1" -db -f $dir/haproxy.cfg ;;
        upstreamer*) set -- "$1" run --config $dir/upstreamer.toml ;;
    esac
    exec taskset -c $cpu "$@"
}

# ticks <cpu>: what it has done until now: the idle ticks, and all that the
# host did not take from it.
ticks() {
    awk -v cpu="cpu$1" '$1 == cpu { for (i = 2; i <= 8; i++) all += $i; print $5 + $6, all }' /proc/stat
}

# load <seconds> <url> <h2load's options>: what h2load says about it.
load() {
    local seconds=$1 url=$2
    shift 2
    set -- "$@" -D $seconds --warm-up-time 500ms "$url"
    if [ "$card" ]; then
        echo "$*" | nc ${origin%:*} 9999
    else
        taskset -c 0,2 h2load -t 2 "$@"
    fi
}

# right <size> <name>: every request that h2load made got its whole answer. The
# bytes are those of the warm-up too, which it leaves out of the requests.
right() {
    grep -q " 0 failed, 0 errored, 0 timeout" $dir/load &&
        grep -q "2xx, 0 3xx, 0 4xx, 0 5xx" $dir/load &&
        awk -v size=$1 '
            /^requests:/ { for (i = 1; i <= NF; i++) if ($i ~ /^succeeded/) done = $(i - 1) }
            /^traffic:/ { gsub(/[()]/, "", $(NF - 1)); data = $(NF - 1) + 0 }
            END { exit !(done && data >= done * size) }
        ' $dir/load && return
    cat $dir/load $dir/log
    fail "$2: not every request got its answer"
}

# stalled: whether a request took 200 ms longer than most did, the least that TCP
# waits before it sends a lost packet again when nothing else tells it to.
stalled() {
    awk '
        function ms(time) { return time ~ /us$/ ? time / 1000 : time ~ /ms$/ ? time + 0 : time * 1000 }
        /^request  / { exit !(ms($4) - ms($5) >= 200) }
    ' $dir/load
}

# measure <name> <size> <url> <h2load's options>: over a card, a run with a
# stall does not count, whichever kernel it was on, unless five in a row have one.
measure() {
    local name=$1 stalls=0
    once "$@"
    while [ "$card" ] && stalled && [ $((stalls += 1)) -lt 5 ]; do once "$@"; done
    [ $stalls = 0 ] || echo "stalled $name $stalls" > /dev/console
    cat $dir/result > /dev/console
}

# once <as measure>: one run, whose lines go to $dir/result.
once() {
    local name=$1 size=$2 url=$3 cpus="0 1 2 3" each idle=
    shift 3
    [ -z "$card" ] || cpus=0
    load $seconds "$url/bytes/$size" "$@" > $dir/load 2>&1 &
    local job=$!
    # The connections and the warm-up are over, and the load is not.
    sleep 1
    for each in $cpus; do ticks $each > $dir/before$each; done
    sleep $((seconds - 1))
    for each in $cpus; do ticks $each > $dir/after$each; done
    wait $job || true
    right $size $name
    for each in $cpus; do
        idle="$idle $(cat $dir/before$each $dir/after$each |
            awk '{ i = $1 - i; a = $2 - a } END { printf "%.1f", 100 * i / a }')"
    done
    awk -v name=$name -v idle="$idle" -v cpu=$cpu '/^finished in/ {
        rate = $(NF - 2)
        print "bench", name, rate, "req/s"
        split(idle, of)
        if (name !~ /^direct/) printf "bench %s_cpu %.0f ns/req\n", name, (100 - of[cpu + 1]) * 1e7 / rate
        print "idle", name idle
    }' $dir/load > $dir/result
}

# fetch <url>: from the proxy, whose certificate is for localhost.
fetch() { curl -sk --resolve localhost:8443:$here "$1"; }

# answers <url>: waits until it does.
answers() {
    for _ in $(seq 100); do
        fetch "$1" > /dev/null && return
        sleep 0.1
    done
    cat $dir/log
    fail "$1 does not answer"
}

# same <url> <size>: the proxy hands on what the origin has.
same() {
    fetch "$1/bytes/$2" > $dir/got
    curl -s "http://$origin/bytes/$2" > $dir/want
    [ "$(stat -c %s $dir/got)" = "$2" ] && cmp $dir/got $dir/want ||
        fail "$1 has another body of $2 bytes than the origin"
}

# all <name> <http url> [<https url>]
all() {
    for size in 1024 65536 1048576; do
        same "$2" $size
        measure ${1}_$size $size "$2" --h1 -c 64
    done
    [ "${3:-}" ] || return 0
    same "$3" 1024
    measure ${1}_h2_1024 1024 "$3" -c 32 -m 8 --connect-to=$here:8443
}

: > $dir/log
answers http://$origin/
all direct http://$origin
for program in nginx haproxy $(cd /nix/profile/bin && ls | grep ^upstreamer); do
    type $program > /dev/null 2>&1 || continue
    (run $program) > $dir/log 2>&1 &
    pid=$!
    answers https://localhost:8443/
    all $program http://$here:8080 https://localhost:8443
    # Which calls of the kernel it uses, if it says so.
    grep -i "epoll\|queue\|io_uring" $dir/log > /dev/console || true
    kill $pid
    wait $pid || true
done
[ "$card" ] || kill %1
