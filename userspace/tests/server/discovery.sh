# Docker's DNS server names the backend on a private bridge. A client
# becomes healthy only when it can fetch the backend's reply by that name.
PATH=$PATH:/run/current-system/sw/bin
set -e
root=$(mktemp -d)
mkdir "$root/bin" "$root/etc"
ln -s "$(readlink -f "$(command -v bash)")" "$root/bin/sh"
cat > "$root/reply" <<'SCRIPT'
while read -r line && [ "$line" != $'\r' ]; do :; done
printf 'HTTP/1.0 200 OK\r\n\r\nready\n'
SCRIPT
tar -C "$root" -c . | docker import - pair > /dev/null
docker network create services > /dev/null
cleanup() {
    docker rm -f client backend > /dev/null
    docker network rm services > /dev/null
}
trap cleanup EXIT
start() {
    docker run -d --network services -v /nix/store:/nix/store:ro "$@" > /dev/null
}
curl=$(readlink -f "$(command -v curl)")
tools=$(dirname "$(readlink -f "$(command -v sleep)")")
start --name client --health-interval 1s --health-timeout 3s --health-retries 1 \
    --health-cmd "[ \"\$($curl -fsS http://backend/)\" = ready ]" \
    pair "$tools/sleep" 60
wait_for() {
    for _ in $(seq 60); do
        [ "$(docker inspect -f '{{.State.Health.Status}}' client)" = "$1" ] && return
        sleep 0.2
    done
    docker inspect -f '{{json .State}}' client
    docker logs client
    docker logs backend
    exit 1
}
wait_for unhealthy
start --name backend pair "$(readlink -f "$(command -v socat)")" \
    TCP-LISTEN:80,fork,reuseaddr 'EXEC:/bin/sh /reply'
wait_for healthy
