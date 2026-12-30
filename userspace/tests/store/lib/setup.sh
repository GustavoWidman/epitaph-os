# Read by every script of the suite: nix on the store the disk came with. The
# first one to run tells nix's database of the paths, and keeps the programs
# from being collected.
set -eu
exec 2>&1
PATH=/nix/profile/bin:/bin:/sbin
HOME=/root
# The store path of the package that the profile has the command `$1` from.
package() {
    local command=$(readlink /nix/profile/bin/$1)
    echo ${command%/bin/*}
}
BASH_PATH=$(package bash)
COREUTILS_PATH=$(package ls)
export PATH HOME BASH_PATH COREUTILS_PATH
fail() { echo "$*"; exit 1; }
# is <what> <got> <want>
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; }

if [ ! -e /nix/var/nix/gcroots/nix ]; then
    mkdir -p /nix/var/nix/gcroots /etc/nix
    cat > /etc/nix/nix.conf <<'CONF'
build-users-group =
sandbox = false
substituters =
experimental-features = nix-command
CONF
    nix-store --load-db < /nix/registration
    for command in bash ls unshare bwrap runc crun ip iperf3 wireguard-go wg nft iptables ipset conntrack \
        setfacl lsusb udevadm evtest loadkeys liburing-tests fusermount3 bindfs sshfs ssh nix; do
        ln -s $(package $command) /nix/var/nix/gcroots/$command
    done
fi
# Fails unless `$2`, what `$1` gave, is `$3`.
is() { [ "$2" = "$3" ] || fail "$1 gave '$2', not '$3'"; }
# Sends for a second from namespace `$1` to the iperf3 that namespace `$2` has
# at `$3`, with the options that follow `$4`, and prints the throughput as
# `bench <$4> <value> MiB/s` to the console. The number is not judged.
stream() {
    local from=$1 to=$2 address=$3 name=$4 result
    shift 4
    mkdir -p /run
    ip netns exec $to iperf3 --server --one-off --daemon --bind $address \
        --pidfile /run/iperf3-$to || fail "no iperf3 in $to"
    listens $to yes
    result=$(ip netns exec $from iperf3 --client $address --time 1 --format M "$@") \
        || fail "$name: $result"
    result=$(echo "$result" | sed -n 's/.* \([0-9.]*\) MBytes\/sec .*receiver/\1/p')
    [ -n "$result" ] || fail "$name moved nothing"
    echo "bench $name $result MiB/s" > /dev/console
    # The next one must not reach this server on its way out.
    listens $to ""
}
# Waits until an iperf3 listens in namespace `$1`, or none does if `$2` is
# empty.
listens() {
    local i found
    for i in $(seq 50); do
        found=$(ip netns exec $1 ss -Htln sport = 5201)
        [ "${found:+yes}" != "$2" ] || return 0
        sleep 0.1
    done
    fail "iperf3 in $1: '$found'"
}
# Fails unless a `conntrack -E` that writes to the file `heard` tells of a new
# connection at once, and not only when a timer looks for those that timed out.
# The command `$@` makes one. A busy machine may need more than one try.
told_at_once() {
    local try before n
    for try in 1 2 3; do
        sleep 1.5
        before=$(grep -c NEW heard)
        for n in $(seq 6); do
            "$@" > /dev/null || fail "no answer to: $*"
            sleep 0.2
            [ $(($(grep -c NEW heard) - before)) -ge "$n" ] || continue 2
        done
        return 0
    done
    fail "a new connection is told late: $(tail -n 3 heard)"
}
