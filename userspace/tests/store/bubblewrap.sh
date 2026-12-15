# bubblewrap, as root and as an ordinary user: programs that see the files
# they were given, and nothing of the machine's processes and network.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT
chmod 755 $dir

cat > $dir/inside.sh <<'SH'
echo /*
echo "$(id -u):$(id -g) $(hostname)"
set -- /proc/[0-9]*
echo $#
ip -o link | cut -d : -f 2
grep -e CapEff -e NoNewPrivs /proc/self/status
touch /nix/mine 2>&1
echo > /dev/null && echo kept > /tmp/file && cat /tmp/file
exit 7
SH
cat > $dir/box.sh <<'SH'
PATH=/nix/profile/bin:/bin
bwrap --ro-bind /nix /nix --ro-bind /bin /bin --ro-bind $1 /box --proc /proc --dev /dev \
    --tmpfs /tmp --unshare-all --die-with-parent --new-session --uid 33 --gid 34 \
    --hostname box sh /box/inside.sh
echo "= $?"
SH
box="/bin /box /dev /nix /proc /tmp
33:34 box
2
 lo
CapEff:	0000000000000000
NoNewPrivs:	1
touch: cannot touch '/nix/mine': Read-only file system
kept
= 7"
is "root's box" "$(sh $dir/box.sh $dir)" "$box"
is "a user's box" "$(/bin/su user -s /bin/sh -c "sh $dir/box.sh $dir")" "$box"
