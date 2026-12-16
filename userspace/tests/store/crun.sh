# crun: a container set up the way podman does it, on an overlay of three image
# layers, in a user namespace, with limits, a seccomp profile and hooks, and
# one that root runs, whose devices a BPF program limits.
. /libexec/store/setup.sh
dir=$(mktemp -d)
mountpoint -q /sys || mount -t sysfs none /sys
mountpoint -q /sys/fs/cgroup || { mount -t cgroup2 none /sys/fs/cgroup; mounted=1; }
trap 'umount $dir/merged 2>/dev/null || true; rm -rf $dir
    [ -z "${mounted-}" ] || umount /sys/fs/cgroup' EXIT
chmod 755 $dir
cd $dir

# A layer has the files as the image has them. The overlay's lower layers are
# mounts that give them to the user namespace's IDs, as podman makes them.
mkdir -p base/bin base/etc base/data base/removed shell/bin change/etc change/data upper work merged state
for empty in dev proc sys run tmp; do mkdir base/$empty; done
cp /bin/busybox base/bin/
echo base > base/etc/release
echo one > base/data/one
echo root:x:0:0:root:/:/bin/sh > base/etc/passwd
for applet in cat chown echo grep head hostname id ls mkdir mknod rm sh stat touch; do
    ln -s busybox shell/bin/$applet
done
echo change > change/etc/release
echo two > change/data/two
mknod change/removed c 0 0
chown 100000:200000 upper
for i in base shell change; do
    mkdir mapped-$i
    mount --bind -o X-mount.idmap="u:0:100000:65536 g:0:200000:65536" $i mapped-$i
done
mount -t overlay overlay -o lowerdir=mapped-change:mapped-shell:mapped-base,upperdir=upper,workdir=work merged
umount mapped-base mapped-shell mapped-change

cat > base/bin/inside <<'SH'
#!/bin/sh
echo "$(id -u):$(id -g) $(hostname) $$ $PWD"
echo $(cat /proc/self/uid_map) , $(cat /proc/self/gid_map)
echo /* /data/*
stat -c '%u:%g' /etc/passwd
cat /etc/release
grep -e NoNewPrivs -e Seccomp: -e CapEff /proc/self/status
echo changed >> /data/one
echo mine > /data/mine
chown 5:6 /data/mine
rm /data/two
cat /proc/self/cgroup
cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max
hostname other 2>&1
mkdir /tmp/new 2>&1
echo > /proc/sys/kernel/domainname 2>&1
cat /proc/sys/net/ipv4/ping_group_range
echo /dev/*
exit 7
SH
cat > base/bin/devices <<'SH'
#!/bin/sh
echo $(cat /proc/self/uid_map)
echo > /dev/null && echo null
mknod /tmp/null c 1 3 && echo > /tmp/null && echo another null
mknod /tmp/disk b 1 0 && cat /tmp/disk 2>&1
mknod /tmp/kmsg c 1 11 && echo > /tmp/kmsg 2>&1
SH
chmod 755 base/bin/inside base/bin/devices

cat > hook.sh <<SH
#!/bin/sh
state=\$(/bin/cat | /bin/tr -d ' ')
case \$state in *'"id":"box"'*) /bin/echo "\$1 \${state##*\"status\":}" | /bin/cut -d , -f 1 >> $dir/hooks ;; esac
SH
chmod 755 hook.sh
caps='"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_SETGID", "CAP_SETUID", "CAP_NET_BIND_SERVICE", "CAP_KILL"'
cat > config.json <<JSON
{
  "ociVersion": "1.2.0",
  "process": {
    "user": { "uid": 0, "gid": 0, "umask": 18, "additionalGids": [0, 10] },
    "args": ["inside"],
    "env": ["PATH=/bin", "container=oci"],
    "cwd": "/data",
    "capabilities": { "bounding": [$caps], "effective": [$caps], "permitted": [$caps] },
    "rlimits": [{ "type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024 }],
    "noNewPrivileges": true,
    "oomScoreAdj": 100
  },
  "root": { "path": "$dir/merged" },
  "hostname": "box",
  "mounts": [
    { "destination": "/proc", "type": "proc", "source": "proc",
      "options": ["nosuid", "noexec", "nodev"] },
    { "destination": "/dev", "type": "tmpfs", "source": "tmpfs",
      "options": ["nosuid", "strictatime", "mode=755", "size=65536k"] },
    { "destination": "/sys", "type": "sysfs", "source": "sysfs",
      "options": ["nosuid", "noexec", "nodev", "ro"] },
    { "destination": "/dev/pts", "type": "devpts", "source": "devpts",
      "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"] },
    { "destination": "/dev/mqueue", "type": "mqueue", "source": "mqueue",
      "options": ["nosuid", "noexec", "nodev"] },
    { "destination": "/dev/shm", "type": "tmpfs", "source": "shm",
      "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=1m"] },
    { "destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup",
      "options": ["rprivate", "nosuid", "noexec", "nodev", "relatime", "ro"] },
    { "destination": "/etc/hostname", "type": "bind", "source": "/etc/passwd",
      "options": ["bind", "rprivate", "ro"] }
  ],
  "hooks": {
    "createRuntime": [{ "path": "$dir/hook.sh", "args": ["hook", "createRuntime"] }],
    "poststart": [{ "path": "$dir/hook.sh", "args": ["hook", "poststart"] }],
    "poststop": [{ "path": "$dir/hook.sh", "args": ["hook", "poststop"] }]
  },
  "linux": {
    "uidMappings": [{ "containerID": 0, "hostID": 100000, "size": 65536 }],
    "gidMappings": [{ "containerID": 0, "hostID": 200000, "size": 65536 }],
    "sysctl": { "net.ipv4.ping_group_range": "0 0" },
    "cgroupsPath": "/box",
    "resources": {
      "devices": [{ "allow": false, "access": "rwm" }],
      "memory": { "limit": 67108864 },
      "cpu": { "shares": 512, "quota": 50000, "period": 100000 },
      "pids": { "limit": 100 }
    },
    "namespaces": [
      { "type": "pid" }, { "type": "network" }, { "type": "ipc" }, { "type": "uts" },
      { "type": "mount" }, { "type": "cgroup" }, { "type": "user" }
    ],
    "seccomp": {
      "defaultAction": "SCMP_ACT_ALLOW",
      "syscalls": [
        { "names": ["sethostname", "setdomainname", "keyctl"],
          "action": "SCMP_ACT_ERRNO", "errnoRet": 38 },
        { "names": ["mkdirat"], "action": "SCMP_ACT_ERRNO", "errnoRet": 122,
          "args": [{ "index": 2, "value": 511, "op": "SCMP_CMP_EQ" }] },
        { "names": ["mkdir"], "action": "SCMP_ACT_ERRNO", "errnoRet": 122,
          "args": [{ "index": 1, "value": 511, "op": "SCMP_CMP_EQ" }] }
      ]
    },
    "maskedPaths": ["/proc/kcore", "/proc/keys", "/proc/acpi", "/sys/firmware"],
    "readonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"]
  }
}
JSON
run() {
    crun --root $dir/state run --bundle $dir box 2>&1 || echo "= $?"
}

is "the container" "$(run)" "0:0 box 1 /data
0 100000 65536 , 0 200000 65536
/bin /data /dev /etc /proc /run /sys /tmp /data/one /data/two
0:0
change
CapEff:	00000000000004eb
NoNewPrivs:	1
Seccomp:	2
0::/
67108864
100
hostname: sethostname: Function not implemented
mkdir: can't create directory '/tmp/new': Quota exceeded
/bin/inside: line 16: can't create /proc/sys/kernel/domainname: Read-only file system
0	0
/dev/core /dev/fd /dev/full /dev/mqueue /dev/null /dev/ptmx /dev/pts /dev/random /dev/shm\
 /dev/stderr /dev/stdin /dev/stdout /dev/tty /dev/urandom /dev/zero
= 7"
is "what the hooks saw" "$(cat hooks)" 'createRuntime "created"}
poststart "running"}
poststop "stopped"}'
is "the files it left" "$(stat -c '%n %u:%g %t' upper/data/*)" "upper/data/mine 100005:200006 0
upper/data/one 100000:200000 0
upper/data/two 0:0 0"
is "the file it changed" "$(cat upper/data/one base/data/one)" "one
changed
one"
[ ! -e /sys/fs/cgroup/box ] || fail "the cgroup is still there"

# Without a user namespace the rules for devices hold: all but the usual ones
# can be made and not used.
sed -i 's/"args": \["inside"\]/"args": ["devices"]/; s/"CAP_KILL"/"CAP_KILL", "CAP_MKNOD"/g
    s/, { "type": "user" }//; /"[ug]idMappings"/d' config.json
is "the devices" "$(run)" "0 0 4294967295
null
another null
cat: can't open '/tmp/disk': Operation not permitted
/bin/devices: line 6: can't create /tmp/kmsg: Operation not permitted
= 1"
