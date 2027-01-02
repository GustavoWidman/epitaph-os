# Containers of Docker, Podman and NixOS go on under one kernel after another,
# which `epitaph-next-kernel` starts, with all that somebody has open to them.
# The second one starts while others come and go. Each check runs before the
# first start and after each, and one that fails keeps no other from running.
export PATH=/run/wrappers/bin:/run/current-system/sw/bin
files=/etc/containers-test
run=/run/containers-test
failed=0
mkdir -p $run
cd /

say() { echo "[$(cut -d' ' -f1 /proc/uptime)] $*"; }

visitor() {
    runuser -u visitor -- env HOME=/home/visitor XDG_RUNTIME_DIR=/run/user/1000 \
        DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus PATH="$PATH" "$@"
}
rootless_docker() { visitor docker -H unix:///run/user/1000/docker.sock "$@"; }

# NAME PATTERN COMMAND...: whether what COMMAND prints has PATTERN.
check() {
    local name=$1 pattern=$2 said
    shift 2
    if declare -F "$1" > /dev/null 2>&1; then
        said=$("$@" 2>&1)
    else
        said=$(timeout 30 "$@" 2>&1)
    fi
    if [[ $said =~ $pattern ]]; then return; fi
    say "wrong: $name: no '$pattern' in: ${said:0:600}"
    failed=$((failed + 1))
}

# Everything has to start, so the first one that does not ends the test.
prepare() {
    set -e
    # The kernel that runs is the next one as well. It comes from a disk of its
    # own.
    mkdir -p /boot
    mcopy -s -i /dev/vdb1 ::/EFI ::/loader /boot/
    echo 'default next.conf' > /boot/loader/loader.conf
    echo "title next
linux /EFI/epitaph/kernel.efi
options $(cat /proc/cmdline)" > /boot/loader/entries/next.conf

    docker load -q -i $files/image.tar
    docker compose --progress quiet -f $files/compose.yaml up -d
    docker exec shop-web-1 sh -c 'echo from the shop > /pages/index.html'
    docker run -dt --name terminal tools:latest sh
    docker run -d --name hostnet --network host --init tools:latest httpd -f -p 8100 -h /bin
    docker run -d --name bare --network none --read-only --tmpfs /tmp --user 65534 \
        --cap-drop ALL --security-opt no-new-privileges tools:latest \
        sh -c 'while :; do date > /tmp/now; sleep 1; done'
    docker run -d --name strong --privileged --pid host --init tools:latest sleep 100000
    docker network create --ipv6 --subnet fd00:7::/64 six
    docker run -d --name six --network six --ip6 fd00:7::7 tools:latest httpd -f -p 80 -h /bin
    docker run -d --name crashes --restart always tools:latest sleep 100000
    docker run -d --name waited tools:latest sh -c 'until [ -e /go ]; do sleep 0.1; done; exit 7'
    # It outlives what is killed in it, as Docker hears of that and of the end of
    # a container in two ways and may hear of the end first.
    docker run -d --name hungry --memory 32m tools:latest sh -c '
        until [ -e /go ]; do sleep 0.1; done
        dd if=/dev/zero bs=100M count=1 of=/dev/null
        code=$?
        until [ -e /end ]; do sleep 0.1; done
        exit $code'
    # Programs of the machine's store.
    local store="--volume /nix/store:/nix/store:ro --volume /etc/passwd:/etc/passwd:ro"
    store+=" --env PATH=$(cat $files/tools)"
    docker run --rm -v data:/data tools:latest \
        sh -c 'mkdir /data/db; chown 65534 /data/db; chmod 700 /data/db'
    docker run -d --name db --user 65534 --tmpfs /tmp:mode=1777 -v data:/data $store tools:latest \
        sh -c 'initdb -D /data/db && exec postgres -D /data/db -c unix_socket_directories=/tmp'
    # Its own processes have to leave the group before it can have others below.
    docker run -d --name inner --privileged --tmpfs /tmp --tmpfs /run -v /var/lib/docker $store \
        tools:latest sh -c '
            mkdir -p /sys/fs/cgroup/init /var/run
            for pid in $(cat /sys/fs/cgroup/cgroup.procs); do
                echo $pid > /sys/fs/cgroup/init/cgroup.procs
            done
            sed "s/ / +/g; s/^/+/" /sys/fs/cgroup/cgroup.controllers \
                > /sys/fs/cgroup/cgroup.subtree_control
            exec dockerd --host unix:///var/run/docker.sock'

    podman network create back
    podman run -d --name pcache --network back tools:latest \
        valkey-server --save '' --protected-mode no
    podman run -d --name pweb --network back -p 8093:80 --memory 64m \
        --health-cmd 'wget -qO- http://127.0.0.1/busybox > /dev/null' --health-interval 5s \
        tools:latest httpd -f -p 80 -h /bin
    podman pod create --name pod -p 8096:80
    podman run -d --pod pod --name inpod tools:latest httpd -f -p 80 -h /bin
    podman run -d --name pusers --userns auto:size=1000 tools:latest sleep 100000
    podman run -d --name pwaited tools:latest \
        sh -c 'until [ -e /go ]; do sleep 0.1; done; exit 7'

    visitor podman load -q -i $files/image.tar
    visitor podman network create mine
    visitor podman run -d --name rcache --network mine tools:latest \
        valkey-server --save '' --protected-mode no
    visitor podman run -d --name rweb --network mine -p 8094:80 --memory 64m tools:latest \
        httpd -f -p 80 -h /bin
    visitor podman run -d --name recho -p 7001:7000 tools:latest \
        socat TCP-LISTEN:7000,fork,reuseaddr EXEC:cat
    rootless_docker load -q -i $files/image.tar
    rootless_docker run -d --name rdocker -p 8097:80 tools:latest httpd -f -p 80 -h /bin

    # Another machine, for all that comes in from outside.
    ip netns add outside
    ip link add out0 type veth peer name in0 netns outside
    ip addr add 10.9.0.1/24 dev out0
    ip link set out0 up
    ip -n outside addr add 10.9.0.2/24 dev in0
    ip -n outside link set in0 up

    comes "the database" docker exec db pgbench -q -h /tmp -i -s 1 postgres
    comes "Docker in Docker" docker exec inner docker version
    docker exec -i inner docker load -q < $files/image.tar
    docker exec inner docker run -d --name innermost tools:latest sleep 100000
    comes "a NixOS container" curl -sS -m 5 http://192.168.100.11/
    comes "the mapped NixOS container" curl -sS -m 5 http://192.168.101.11/
    comes "the declared container" curl -sS -m 5 -o /dev/null http://127.0.0.1:8091/busybox
    set +e
}

# NAME COMMAND...: waits until COMMAND works.
comes() {
    local name=$1 i
    shift
    for i in {1..60}; do
        if "$@" > $run/comes 2>&1; then return; fi
        sleep 0.5
    done
    say "$name does not come up: $(cat $run/comes)"
    return 1
}

# NAME COMMAND...: has COMMAND stay, which prints each line that it gets.
hold() {
    local name=$1 fd
    shift
    mkfifo $run/$name.in
    "$@" < $run/$name.in > $run/$name.out 2>&1 &
    exec {fd}> $run/$name.in
    held[$name]=$fd
}
declare -A held

answers() {
    local word="word-$RANDOM$RANDOM" i
    echo "$word" >&"${held[$1]}"
    for i in {1..100}; do
        if grep -q "$word" $run/$1.out; then echo "$1 answers"; return; fi
        sleep 0.05
    done
    echo "nothing comes back: $(tail -n 3 $run/$1.out)"
}

open() {
    hold proxied socat - TCP:127.0.0.1:7000
    hold translated socat - TCP:10.0.2.15:7000
    hold outside ip netns exec outside socat - TCP:10.9.0.1:7000
    hold rootless socat - TCP:127.0.0.1:7001
    hold exec docker exec -i shop-echo-1 cat
    hold terminal script -qec 'docker exec -it shop-web-1 cat' /dev/null
    hold pexec podman exec -i pcache cat
    hold guest systemd-run -q --machine guest --pipe /run/current-system/sw/bin/cat
    docker logs -f shop-ticker-1 > $run/ticks 2>&1 &
    docker stats --format '{{.Name}} {{.MemUsage}}' > $run/stats 2>&1 &
    docker wait waited > $run/waited 2>&1 &
    podman wait pwaited > $run/pwaited 2>&1 &
    ip netns exec outside valkey-cli -h 10.9.0.1 -r 100000000 -i 0.01 incr n > $run/counted 2>&1 &
    docker exec db pgbench -h /tmp -c 4 -T 100000 -P 1 postgres > $run/bench 2>&1 &
    requests > $run/requests 2>&1 &
    sleep 1
    note
}

# One request after another from the other machine, and those that fail.
requests() {
    while sleep 0.05; do
        ip netns exec outside curl -sSf -m 20 -o /dev/null http://10.9.0.1:8090/ || echo "one failed"
    done
}

# What has to be the same after a start.
kept=(rules interfaces people)
note() {
    local what
    for what in "${kept[@]}"; do $what > $run/$what; done
    group cpu.stat | used > $run/used
}
rules() { iptables-save | sed 's/\[.*\]//; /^#/d'; }
interfaces() { ip -br link | sort; }
pids() {
    docker ps -q | xargs docker inspect -f '{{.State.Pid}}'
    podman ps -q | xargs podman inspect -f '{{.State.Pid}}'
    visitor sh -c 'podman ps -q | xargs podman inspect -f "{{.State.Pid}}"'
    machinectl show guest mapped -P Leader | grep .
}
# The first process of each container, and what that may do and sees.
people() {
    local pid
    for pid in $(pids | sort -n); do
        echo "$pid $(cut -d' ' -f22 /proc/$pid/stat) $(cat /proc/$pid/cgroup /proc/$pid/oom_score_adj)"
        grep -E '^(Seccomp|Cap|NoNew|Uid|Gid|Groups|NSpid)' /proc/$pid/status
        cat /proc/$pid/limits
        cut -d' ' -f4- /proc/$pid/mountinfo | sed -E 's/ (shared|master|propagate_from):[0-9]+//g'
    done
}
is_same() { $1 | diff $run/$1 - && echo same; }

group() {
    local pid
    pid=$(docker inspect -f '{{.State.Pid}}' shop-cache-1)
    cat "/sys/fs/cgroup$(cut -d: -f3 /proc/$pid/cgroup)/$1"
}
used() { awk '$1 == "usage_usec" { print $2 }'; }
uses_more() { [ "$(group cpu.stat | used)" -ge "$(cat $run/used)" ] && echo more; }

grows() {
    local lines i
    lines=$(wc -l < $run/$1)
    for i in {1..100}; do
        if [ "$(wc -l < $run/$1)" -gt "$lines" ]; then echo "$1 grows"; return; fi
        sleep 0.1
    done
    echo "nothing new: $(tail -n 3 $run/$1)"
}
has_all() { awk '{ sub("tick ", "") } NR > 1 && $1 != last + 1 { print last, "and then", $1 } { last = $1 } END { print "end" }' $run/$1; }
none_of() { grep -iE "$1" $run/$2 || echo none; }

# A look of `docker inspect` at the checks of its health.
checks_health() {
    local last i
    last=$(health_log)
    for i in {1..100}; do
        if [ "$(health_log)" != "$last" ]; then
            docker inspect -f '{{.State.Health.Status}} {{.State.Health.FailingStreak}}' shop-web-1
            return
        fi
        sleep 0.1
    done
    echo "no check after $last"
}
health_log() { docker inspect -f '{{range .State.Health.Log}}{{.End}} {{end}}' shop-web-1; }

starts_again() {
    local old new i
    old=$(docker inspect -f '{{.State.Pid}}' crashes)
    kill -9 "$old"
    for i in {1..50}; do
        new=$(docker inspect -f '{{.State.Pid}}' crashes)
        if [ "$new" != "$old" ] && [ "$new" != 0 ]; then echo again; return; fi
        sleep 0.1
    done
}
too_much() { docker exec shop-cache-1 sh -c 'dd if=/dev/zero bs=200M count=1 of=/dev/null; echo ended $?'; }
too_many() { docker exec shop-cache-1 sh -c 'i=0; while [ $i -lt 60 ]; do sleep 3 & i=$((i+1)); done; wait'; }
device() { docker exec shop-web-1 sh -c 'mknod /disk b 253 0; dd if=/disk of=/dev/null count=1'; }

fetch() { curl -sS -m 10 "$@"; }
code() { fetch -o /dev/null -w '%{http_code}' "$@"; }
from_outside() { ip netns exec outside curl -sS -m 10 "$@"; }

checks() {
    local what name
    for what in "${kept[@]}"; do check "the $what" '^same$' is_same $what; done
    for name in "${!held[@]}"; do check "what is open: $name" 'answers$' answers "$name"; done

    check "a port by docker-proxy" 'from the shop' fetch http://127.0.0.1:8090/
    check "a port by its translation" 'from the shop' fetch http://10.0.2.15:8090/
    check "a port from outside" 'from the shop' from_outside http://10.9.0.1:8090/
    check "the network of the host" '^200$' code http://127.0.0.1:8100/busybox
    check "a network of IPv6" '^200$' code -g 'http://[fd00:7::7]/busybox'
    check "Podman's declared port" '^200$' code http://127.0.0.1:8091/busybox
    check "Podman's port" '^200$' code http://127.0.0.1:8093/busybox
    check "Podman's port from outside" '^200$' \
        from_outside -o /dev/null -w '%{http_code}' http://10.9.0.1:8093/busybox
    check "a pod's port" '^200$' code http://127.0.0.1:8096/busybox
    check "a user's port" '^200$' code http://127.0.0.1:8094/busybox
    check "a port of a user's Docker" '^200$' code http://127.0.0.1:8097/busybox
    check "a NixOS container" 'from the guest' fetch http://192.168.100.11/
    check "a mapped NixOS container" 'from the mapped' fetch http://192.168.101.11/
    check "tracked connections" 'ESTABLISHED.*dport=7000' conntrack -L -p tcp --dport 7000

    check "Docker's names" 'PONG' docker exec shop-web-1 valkey-cli -h cache ping
    check "Podman's names" 'PONG' podman exec pweb valkey-cli -h pcache ping
    check "a user's names" 'PONG' visitor podman exec rweb valkey-cli -h rcache ping

    check "docker logs" 'ticks grows' grows ticks
    check "all lines of docker logs" '^end$' has_all ticks
    check "docker stats" 'stats grows' grows stats
    check "one connection from outside" 'counted grows' grows counted
    check "all answers on it" '^end$' has_all counted
    check "requests from outside" '^none$' none_of . requests
    check "the database" 'bench grows' grows bench
    check "the clients of the database" '^none$' none_of 'error|abort|fatal' bench

    check "checks of the health" '^healthy 0$' checks_health
    check "Podman's checks of the health" '^healthy$' podman inspect -f '{{.State.Health.Status}}' pweb
    check "the restart of one that ends" '^again$' starts_again
    check "a terminal" 'here' docker exec terminal sh -c 'echo here > /dev/console && echo here'
    check "a tmpfs" ':' docker exec bare cat /tmp/now
    check "the processes of the host" 'epitaph/init' docker exec strong ps
    check "Docker in Docker" 'deep' docker exec inner docker exec innermost echo deep
    check "ids of its own" ' 0 +[1-9]' podman exec pusers cat /proc/self/uid_map
    check "a command in a user's Docker" 'here' rootless_docker exec rdocker echo here
    check "the units of a NixOS container" 'running|degraded' \
        nixos-container run guest -- systemctl is-system-running

    check "memory.max" '^100663296$' group memory.max
    check "pids.max" '^50$' group pids.max
    check "cpu.max" '^50000 100000$' group cpu.max
    check "its use of the CPU" '^more$' uses_more
    check "the limit of memory" 'ended 137' too_much
    check "the limit of processes" 'fork' too_many
    check "docker stats once" 'shop-cache-1 [0-9.]+[KM]iB / 96MiB' \
        docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'
    check "a device" 'not permitted' device

    check "a new container" 'PONG' \
        docker run --rm --network shop_default -p 8099:80 tools:latest valkey-cli -h cache ping
    check "a new one of Podman" 'PONG' \
        podman run --rm --network back -p 8098:80 tools:latest valkey-cli -h pcache ping
    check "a new one of a user" 'PONG' \
        visitor podman run --rm --network mine tools:latest valkey-cli -h rcache ping
    # One has started again.
    note
}

# Those that waited since before the first start, and what is seen once.
ends() {
    docker exec waited touch /go
    podman exec pwaited touch /go
    docker exec hungry touch /go
    for i in {1..50}; do
        if [ -s $run/waited ] && [ -s $run/pwaited ]; then break; fi
        sleep 0.1
    done
    check "docker wait" '^7$' cat $run/waited
    check "podman wait" '^7$' cat $run/pwaited
    for i in {1..100}; do
        if [ "$(docker inspect -f '{{.State.OOMKilled}}' hungry)" = true ]; then break; fi
        sleep 0.1
    done
    docker exec hungry touch /end
    check "a lack of memory" '^137 true$' timeout 20 sh -c \
        'docker wait hungry > /dev/null; docker inspect -f "{{.State.ExitCode}} {{.State.OOMKilled}}" hungry'
    note
    systemctl restart docker
    check "the containers after a restart of Docker" '^same$' is_same people
}

# Has the kernel start again, and nothing stop for that.
start() {
    local said
    if said=$(epitaph-next-kernel start --again 2>&1) && [[ $said != *Stopping* ]]; then
        say "$said"
        return
    fi
    say "wrong: a start: $said"
    failed=$((failed + 1))
}

# NAME COMMAND...: runs one container after another.
churn() {
    local name=$1 count=0 said
    shift
    while [ -e $run/churn ]; do
        said=$("$@" 2>&1) || echo "$said" >> $run/churned
        count=$((count + 1))
        sleep 0.2
    done
    say "$count of $name came and went"
}

start_at_work() {
    local jobs=()
    touch $run/churn $run/churned
    churn Docker docker run --rm --network shop_default tools:latest true &
    jobs+=($!)
    churn Podman podman run --rm --network back tools:latest true &
    jobs+=($!)
    churn "a user" visitor podman run --rm tools:latest true &
    jobs+=($!)
    # Its step has a tree of mounts that is in no namespace until its end.
    docker build -q --no-cache -t built - > $run/build 2>&1 <<'EOF' &
FROM tools:latest
RUN for i in $(seq 60); do sleep 0.25; echo "built $i"; done > /x
EOF
    jobs+=($!)
    sleep 3
    start
    check "a build in the middle of its step" '^$' cat $run/build
    sleep 1
    rm $run/churn
    wait "${jobs[@]}"
    check "those that came and went" '^none$' none_of . churned
    check "an image that was built meanwhile" 'built 60' docker run --rm built cat /x
}

# Most of them end only by force, for which the machine waits when it stops.
clean() {
    docker ps -q | xargs -r docker kill
    podman kill --all
    visitor podman kill --all
    rootless_docker kill rdocker
}
trap 'clean > $run/cleaned 2>&1' EXIT

# Not as part of a condition, where `set -e` would do nothing.
(prepare) > $run/prepared 2>&1
if [ $? != 0 ]; then
    cat $run/prepared
    exit 1
fi
say "all containers run"
open
checks
say "checked before the first start"
start
checks
say "checked after the first start"
start_at_work
checks
say "checked after the second start"
ends
say "$failed were wrong"
[ $failed = 0 ]
