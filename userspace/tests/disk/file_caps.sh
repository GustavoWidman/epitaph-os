# A program whose file capabilities make no sense does not start, rather than
# start without what it was to have. `setxattr` takes none such, so debugfs
# writes them to a disk that is not mounted.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /caps
tidy() {
    umount /caps 2> /dev/null || true
    rm -f /caps.img /caps.value
    rmdir /caps
}
trap tidy EXIT
truncate -s 64M /caps.img
mkfs.ext4 -q -F -b 4096 /caps.img
mount -t ext4 -o loop /caps.img /caps
for name in plain first second third short unknown long; do
    cp /bin/busybox "/caps/$name"
    chmod 755 "/caps/$name"
done
umount /caps

# Each has CAP_NET_RAW, in as many words as its name says it has.
raw='\000\040\000\000'
none='\000\000\000\000'
set_caps() {
    printf "$2" > /caps.value
    debugfs -w -R "ea_set -f /caps.value $1 security.capability" /caps.img
}
set_caps first "\000\000\000\001$raw$none"
set_caps second "\000\000\000\002$raw$none$none$none"
set_caps third "\000\000\000\003$raw$none$none$none$none"
set_caps short "\000\000\000\002$raw$none"
set_caps unknown "\000\000\000\004$raw$none$none$none"
set_caps long "\000\000\000\003$raw$none$none$none$none$none"

mount -t ext4 -o loop /caps.img /caps
python3 -c '
import errno, os, subprocess
def error(name):
    try:
        subprocess.run(["busybox", "true"], executable=f"/caps/{name}", check=True)
    except OSError as err:
        return errno.errorcode[err.errno]
wanted = {
    "plain": None, "first": None, "second": None, "third": None,
    "short": "EINVAL", "unknown": "EINVAL", "long": "ERANGE",
}
got = {name: error(name) for name in wanted}
assert got == wanted, got
'
umount /caps
