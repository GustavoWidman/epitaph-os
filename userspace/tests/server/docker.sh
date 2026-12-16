# Docker runs containers of an image on layers of overlayfs, with a network of
# their own whose ports it publishes, and stops them.
PATH=$PATH:/run/current-system/sw/bin
bash=$(readlink -f "$(command -v bash)")
tools=$(dirname "$(readlink -f "$(command -v cat)")")
run() {
    docker run --volume /nix/store:/nix/store:ro --env PATH="$tools" "$@"
}
failed() {
    echo "$*"
    docker ps --all
    journalctl -b -u docker -u containerd --no-pager -n 30
    exit 1
}
mkdir -p /tmp/image/etc
echo layered > /tmp/image/etc/below
tar -C /tmp/image -c . | docker import - tested > /dev/null || failed "no image"
said=$(run --rm --memory 64m --pids-limit 50 --hostname inside tested "$bash" -c '
    cat /etc/below
    echo changed > /etc/below && cat /etc/below
    echo "$HOSTNAME $$ $(stat -f -c %T /)"
    cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max') || failed "it ended with $?: $said"
echo "$said"
[ "$said" = "layered
changed
inside 1 overlayfs
67108864
50" ] || failed "not what was asked for"

# A server in one, reached through the port of the machine it has.
cat > /tmp/answer.sh <<'SCRIPT'
while read -r line && [ "$line" != $'\r' ]; do :; done
printf 'HTTP/1.0 200 OK\r\n\r\nfrom a container\n'
SCRIPT
run --detach --name server --publish 8090:80 --volume /tmp/answer.sh:/answer.sh:ro tested \
    "$(readlink -f "$(command -v socat)")" TCP-LISTEN:80,fork,reuseaddr "EXEC:$bash /answer.sh" \
    > /dev/null || failed "no server"
for address in 127.0.0.1 10.0.2.15; do
    said=$(curl -sS --retry 10 --retry-all-errors --retry-delay 1 --max-time 20 http://$address:8090/)
    [ "$said" = "from a container" ] || failed "$address said '$said'"
done
[ "$(docker exec server "$bash" -c 'echo $PPID')" = 0 ] || failed "nothing runs inside it"
docker stop --timeout 2 server > /dev/null || failed "it does not stop"
docker rm server > /dev/null || failed "it does not go"
