# The sandbox: a build has what it was given and nothing of the machine. Each
# thing a build is kept from, one outside of the sandbox reaches.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'kill $server 2>/dev/null || true; rm -rf $dir' EXIT

echo secret > /etc/outside
httpd -f -p 127.0.0.1:8099 -h $dir &
server=$!

cat > $dir/build.nix <<'NIX'
let
  run = import /libexec/store/run.nix;
in {
  input = run "input" "echo made > $out";
  closed = run "closed" ''
    test "$(cat ${run "input" "echo made > $out"})" = made
    test "$(id -u):$(id -g)" = 1000:100
    test "$(uname -n)" = localhost
    test "$NIX_BUILD_TOP" = /build
    echo scratch > /tmp/file
    echo scratch > /dev/shm/file
    set -- /proc/[0-9]*
    test "$*" = /proc/1
    test $$ = 1
    while read -r name rest; do
      case $name in lo: | *"|"* | Inter* | face*) ;; *) echo "$name"; exit 1 ;; esac
    done < /proc/net/dev
    mkdir $out
    echo /* > $out/root
    ls /nix/store > $out/store
  '';
  path = run "path" "cat /etc/outside > $out";
  store = run "store" "cat ${builtins.getEnv "UTIL_LINUX"}/bin/unshare > $out";
  network = run "network" "exec 3<> /dev/tcp/127.0.0.1/8099; echo > $out";
  process = run "process" "kill -0 ${builtins.getEnv "SERVER"}; echo > $out";
}
NIX
export SERVER=$server UTIL_LINUX=$(package unshare)
build() {
    nix build --no-link --print-out-paths --print-build-logs --option sandbox $1 \
        -f $dir/build.nix $2 2> $dir/log
}

out=$(build true closed) || fail "the sandboxed build failed: $(cat $dir/log)"
[ "$(cat $out/root)" = "/bin /build /dev /etc /nix /proc /tmp" ] ||
    fail "a build sees $(cat $out/root)"
grep -q util-linux $out/store && fail "a build sees $(cat $out/store)"
[ "$(stat -c '%a %u %g' $out)" = "555 0 0" ] ||
    fail "$out has mode and owner $(stat -c '%a %u %g' $out)"

while read -r what why; do
    build true $what > /dev/null && fail "a sandboxed build reached a $what outside"
    grep -q "$why" $dir/log || fail "a sandboxed build failed: $(cat $dir/log)"
    build false $what > /dev/null || fail "no build reaches a $what: $(cat $dir/log)"
done <<'OUTSIDE'
path /etc/outside: No such file or directory
store unshare: No such file or directory
network Connection refused
process No such process
OUTSIDE
