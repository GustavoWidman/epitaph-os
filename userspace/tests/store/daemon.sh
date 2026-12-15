# nix-daemon: an ordinary user, who cannot write to the store, has it build
# through its socket, which tells the daemon who asks.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'kill $daemon 2>/dev/null || true; rm -rf $dir' EXIT
chmod 755 $dir
nix-daemon > $dir/daemon.log 2>&1 &
daemon=$!
for i in $(seq 50); do
    [ -S /nix/var/nix/daemon-socket/socket ] && break
    sleep 0.1
done

cat > $dir/build.nix <<'NIX'
(import /libexec/store/run.nix) "asked-for" "id -u > $out"
NIX
cat > $dir/ask.sh <<'SH'
set -eu
export NIX_REMOTE=daemon HOME=$(mktemp -d)
nix store info --json
path=$(nix-build --no-out-link "$1")
echo "$path"
! touch /nix/store/mine 2>/dev/null
SH
/bin/su user -s /bin/sh -c "sh $dir/ask.sh $dir/build.nix" > $dir/out 2> $dir/log ||
    fail "the user's build failed: $(cat $dir/out $dir/log $dir/daemon.log)"
grep -q '"trusted":false' $dir/out || fail "the daemon trusts the user: $(cat $dir/out)"
path=$(tail -n 1 $dir/out)
[ "$(cat $path)" = 0 ] || fail "$path holds $(cat $path)"
[ "$(stat -c '%u %a' $path)" = "0 444" ] || fail "$path is of $(stat -c '%u %a' $path)"
