# podman as root and as an ordinary user, with the overlay storage driver, which
# the user also has over fuse-overlayfs, and with both crun and runc: images
# from an archive and from a Containerfile, volumes, limits, user namespaces,
# exec, containers left to run and the network that root's containers have.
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
firewall_driver = "nftables"
CONF
# A `graphroot` here would be the user's as well as root's.
printf '[storage]\ndriver = "overlay"\n' > /etc/containers/storage.conf

dir=$(mktemp -d)
chmod 755 $dir
mkdir -p $dir/root/bin $dir/root/etc $dir/root/tmp
chmod 1777 $dir/root/tmp
busybox=/bin/busybox
if test -x /libexec/apps/busybox; then busybox=/libexec/apps/busybox; fi
cp "$busybox" $dir/root/bin
for name in cat grep hostname httpd id ls mkdir mv readlink rm sh sleep stat touch wget; do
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

# The default network: netavark's bridge, and its rules for what is published,
# what leaves and what a name server for containers hears. `beyond` is another
# machine, which knows no way to the containers.
get() { wget -T 5 -qO - "http://$1/who"; }
serve='mkdir /www; hostname > /www/who; exec httpd -f -p 80 -h /www'
asks() { podman run --rm --network "$1" box wget -T 5 -qO - "http://$2/who"; }
is_up() { [ "$(get "$1")" = "$2" ]; }
mkdir $dir/www
echo machine > $dir/www/who
ip link set lo up
echo "nameserver 127.0.0.1" > /etc/resolv.conf
unshare -n sleep 1000 &
beyond=$!
is_apart() { [ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/$beyond/ns/net)" ]; }
until_ is_apart
in_beyond() { nsenter -t $beyond -n "$@"; }
# The other end gets the first name that is free.
ip link add out type veth
ip link set veth0 netns $beyond
ip address add 10.90.0.1/24 dev out
ip link set out up
in_beyond ip address add 10.90.0.2/24 dev veth0
in_beyond ip link set veth0 up
httpd -p 8000 -h $dir/www
in_beyond httpd -p 8000 -h $dir/www

podman run -d --name web --hostname web -p 8080:80 box sh -c "$serve" > /dev/null
web=$(podman inspect -f '{{.NetworkSettings.IPAddress}}' web)
until_ is_up $web web
is "a container to the machine" "$(asks podman 10.88.0.1:8000)" machine
is "a container to another" "$(asks podman $web)" web
is "a container to beyond" "$(asks podman 10.90.0.2:8000)" machine
is "a published port, from here" "$(get 127.0.0.1:8080)" web
is "a published port, by an address" "$(get 10.90.0.1:8080)" web
is "a published port, from a container" "$(asks podman 10.88.0.1:8080)" web
is "a published port, from beyond" "$(in_beyond wget -T 5 -qO - http://10.90.0.1:8080/who)" web

podman network create lan > /dev/null
podman run -d --name named --hostname named --network lan box sh -c "$serve" > /dev/null
until_ podman exec named cat /www/who
is "a container by its name" "$(asks lan named)" named
podman rm -f -t 0 web named > /dev/null
podman network rm lan > /dev/null
! get 127.0.0.1:8080 2> /dev/null || fail "the port outlived its container"

# The same rules from iptables-nft.
export NETAVARK_FW=iptables
podman run -d --name web --hostname web -p 8080:80 box sh -c "$serve" > /dev/null
until_ is_up 127.0.0.1:8080 web
is "iptables, to beyond" "$(asks podman 10.90.0.2:8000)" machine
is "iptables, from beyond" "$(in_beyond wget -T 5 -qO - http://10.90.0.1:8080/who)" web
podman rm -f -t 0 web > /dev/null
unset NETAVARK_FW
kill $beyond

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

# The same with fuse-overlayfs, for disks that the kernel's overlay cannot take.
# Everyone may serve files, as udev has it.
chmod 666 /dev/fuse
cat > $home/storage.conf <<CONF
[storage]
driver = "overlay"
graphroot = "$home/served"
runroot = "$home/run/served"
[storage.options.overlay]
mount_program = "$(command -v fuse-overlayfs)"
CONF
as_user CONTAINERS_STORAGE_CONF=$home/storage.conf sh $dir/contained.sh $dir "'overlay false'" \
    || fail "with fuse-overlayfs"
