# podman as root and as an ordinary user, with the overlay storage driver and
# with both crun and runc: images from an archive and from a Containerfile,
# volumes, limits, user namespaces, exec and containers left to run.
. /libexec/apps/setup.sh

is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; }

mountpoint -q /sys || mount -t sysfs none /sys
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
# podman would make /var/lib for root alone, and other tests have users in it.
mkdir -p /dev/pts /dev/shm /dev/mqueue /run /var/lib /var/tmp /etc/containers
mountpoint -q /dev/pts || mount -t devpts -o gid=5,mode=620,ptmxmode=666 none /dev/pts
mountpoint -q /dev/shm || mount -t tmpfs -o mode=1777 none /dev/shm
chmod 1777 /var/tmp
echo '{ "default": [{ "type": "insecureAcceptAnything" }] }' > /etc/containers/policy.json
cat > /etc/containers/containers.conf <<'CONF'
[engine]
cgroup_manager = "cgroupfs"
events_logger = "file"
[network]
default_rootless_network_cmd = "none"
CONF
cat > /etc/containers/storage.conf <<'CONF'
[storage]
driver = "overlay"
graphroot = "/var/lib/containers/storage"
runroot = "/run/containers/storage"
CONF

dir=$(mktemp -d)
chmod 755 $dir
mkdir -p $dir/root/bin $dir/root/etc $dir/root/tmp
chmod 1777 $dir/root/tmp
cp /bin/busybox $dir/root/bin
for name in cat grep hostname id ls mkdir mv readlink rm sh sleep stat touch; do
    ln -s busybox $dir/root/bin/$name
done
echo 'root:x:0:0:root:/:/bin/sh' > $dir/root/etc/passwd
echo first > $dir/root/etc/text
tar -C $dir/root -cf $dir/root.tar .

# The same for root and for a user: what containers do in their filesystem,
# their namespaces and from outside.
cat > $dir/contained.sh <<'SCRIPT'
set -eu
dir=$1
fail() { echo "$*"; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; }
run() { podman run --rm --network none "$@"; }

podman import -q $dir/root.tar box > /dev/null || fail "podman import"
is "the storage" "$(podman info -f '{{.Store.GraphDriverName}} {{index .Store.GraphStatus "Native Overlay Diff"}}')" "$2"

is "a container" "$(run box sh -c '
    echo second > /etc/text; mv /etc/passwd /etc/users; rm -r /tmp; mkdir /tmp
    cat /etc/text; ls /etc/users; id -u; echo $$; hostname
' | tr '\n' ' ' | cut -d ' ' -f 1-4)" "second /etc/users 0 1"
is "the next one" "$(run box cat /etc/text)" "first"
is "its exit status" "$(run box sh -c 'exit 7' || echo $?)" 7
is "a read-only one" "$(run --read-only box sh -c '
    touch /new 2> /dev/null || echo refused; touch /tmp/new && echo made' | tr '\n' ' ')" \
    "refused made "
is "its capabilities" "$(run --cap-drop all box grep CapEff /proc/self/status | tr -d '\t')" \
    "CapEff:0000000000000000"

mkdir -p $dir/shared
echo outside > $dir/shared/file
run -v $dir/shared:/shared:ro box sh -c 'cat /shared/file; ! touch /shared/new 2> /dev/null' \
    > $dir/out || fail "a shared directory: $(cat $dir/out)"
is "a shared directory" "$(cat $dir/out)" outside
podman volume create data > /dev/null
run -v data:/data box sh -c 'echo kept > /data/file'
is "a volume" "$(run -v data:/data box cat /data/file)" kept

# An image of two more layers, and what one takes away.
mkdir -p $dir/build
cat > $dir/build/Containerfile <<'FILE'
FROM localhost/box
RUN echo built > /etc/built && rm /etc/text && mkdir /etc/dir && touch /etc/dir/file
RUN rm -r /etc/dir && mkdir /etc/dir && echo second >> /etc/built
CMD ["cat", "/etc/built"]
FILE
podman build -q --network none -t built $dir/build > $dir/out 2>&1 || fail "podman build: $(cat $dir/out)"
is "what was built" "$(run built | tr '\n' ' ')" "built second "
is "its layers" "$(run built sh -c 'ls /etc/dir; ls /etc/text 2> /dev/null || echo gone')" gone
is "what changed" "$(podman diff built | grep -c .)" "$(podman diff built | sort -u | grep -c .)"

# One left to run.
podman run -d --name kept --network none box sh -c 'trap "exit 3" TERM; echo started; while :; do sleep 0.1; done' > /dev/null
until podman logs kept | grep -q started; do sleep 0.1; done
is "podman exec" "$(podman exec kept sh -c 'echo inside > /tmp/made; cat /proc/1/comm')" sh
is "podman diff" "$(podman diff kept | grep made)" "A /tmp/made"
is "podman cp" "$(podman cp kept:/tmp/made $dir/made && cat $dir/made)" inside
podman stop -t 10 kept > /dev/null
is "podman stop" "$(podman inspect -f '{{.State.Status}} {{.State.ExitCode}}' kept)" "exited 3"
podman commit -q kept again > /dev/null
is "podman commit" "$(run again cat /tmp/made)" inside
podman rm kept > /dev/null
SCRIPT

sh $dir/contained.sh $dir "overlay true" || fail "as root"

# A limit, and a user namespace whose files come through an ID-mapped mount.
is "a limit" "$(podman run --rm --network none -m 64m --pids-limit 40 box \
    sh -c 'cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max' | tr '\n' ' ')" "67108864 40 "
mapped="--uidmap 0:100000:1000 --gidmap 0:100000:1000"
is "a user namespace" "$(podman run --rm --network none $mapped box \
    sh -c 'cat /proc/self/uid_map; stat -c %u:%g /etc/text; touch /new; stat -c %u /new' |
    tr -s ' \n' ' ')" " 0 100000 1000 0:0 0 "
is "the host's network" "$(podman run --rm --network host box \
    sh -c 'readlink /proc/self/ns/net')" "$(readlink /proc/self/ns/net)"
is "runc" "$(podman --runtime "$(command -v runc)" run --rm --network none -m 64m $mapped box \
    sh -c 'id -u; cat /sys/fs/cgroup/memory.max; touch /new && echo made' | tr '\n' ' ')" \
    "0 67108864 made "

# A user, whose ids come from newuidmap.
echo 'user:100000:65536' | tee /etc/subuid > /etc/subgid
for name in newuidmap newgidmap; do
    cp "$(command -v $name)" /bin/$name
    chmod 4755 /bin/$name
done
home=$(mktemp -d)
mkdir $home/run
chown -R user $home $dir
chmod 700 $home/run
as_user() {
    su user -s /bin/sh -c "PATH=/bin:$PATH HOME=$home XDG_RUNTIME_DIR=$home/run $*"
}
as_user sh $dir/contained.sh $dir "'overlay true'" || fail "as a user"
is "the processes of a user's container" \
    "$(as_user podman run --rm --network none box cat /proc/self/uid_map | tr -s ' \n' ' ')" \
    " 0 $(id -u user) 1 1 100000 65536 "
