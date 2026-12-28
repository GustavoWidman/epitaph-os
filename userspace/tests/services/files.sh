# A service can write to, run programs from and see only the files its unit
# leaves it.
. /usr/lib/epitaph/lib

mkdir -p /srv/a/in /srv/b /srv/c /var/lib /var/tmp /home/user /root /boot
echo secret | tee /srv/c/file > /srv/file
all="/ /etc /usr /boot /var/lib /tmp /home /root /srv/a /srv/a/in /srv/b"
written() {
    same "where $1 lets it write" "$(as_service "$1" "writes $all")" "$2"
}
written 'ProtectSystem=no' "$all"
written 'ProtectSystem=yes' "/ /etc /var/lib /tmp /home /root /srv/a /srv/a/in /srv/b"
written 'ProtectSystem=full' "/ /var/lib /tmp /home /root /srv/a /srv/a/in /srv/b"
written 'ProtectSystem=strict' "/home /root"
written 'ProtectHome=read-only' "/ /etc /usr /boot /var/lib /tmp /srv/a /srv/a/in /srv/b"
written 'ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/srv /var/lib
ReadOnlyPaths=/srv/a
ReadWritePaths=/srv/a/in -/nowhere' "/var/lib /srv/a/in /srv/b"
written 'ReadOnlyPaths=/nowhere' "status 226"

# The unit's own directories stay writable.
same "its own directories" "$(as_service 'ProtectSystem=strict
StateDirectory=own own/in
RuntimeDirectory=own
CacheDirectory=own:alias' 'writes /var/lib /var/lib/own /var/lib/own/in $RUNTIME_DIRECTORY /var/cache/own /var/cache/alias /var/cache')" \
    "/var/lib/own /var/lib/own/in /run/own /var/cache/own /var/cache/alias"

same "what is hidden" "$(as_service 'ProtectHome=yes
InaccessiblePaths=/srv/c /srv/file' 'ls /home /root /srv/c; cat /srv/file; stat -c %a /home /srv/c /srv/file' 2>&1)" \
    "/home: /root: /srv/c: 0 0 0"
same "an empty home" "$(as_service 'ProtectHome=tmpfs' 'ls -A /home /root; writes /home /root')" "/home: /root:"

same "where programs run" "$(as_service 'NoExecPaths=/srv
ExecPaths=/srv/a/in' 'runs /tmp /srv/a /srv/a/in /srv/b')" "/tmp /srv/a/in"

# Files of one place at another, and empty places.
same "what is bound" "$(as_service 'BindPaths=/srv/c:/srv/a/new
BindReadOnlyPaths=/srv/c:/srv/b -/nowhere:/srv/never
BindReadOnlyPaths=/srv/file:/run/named' \
    'cat /srv/a/new/file /srv/b/file; cmp /srv/file /run/named && writes /srv/a/new /srv/b; ls /srv')" \
    "secret secret /srv/a/new a b c file"
[ ! -e /srv/b/file ] || fail "a bind of the service is seen outside"
same "the places made for it" "$(stat -c %a /srv/a/new /run/named | xargs)" "755 644"
same "what is empty" "$(as_service 'TemporaryFileSystem=/srv:ro /var/lib:size=1M,mode=0700
BindPaths=/srv/c' 'ls /srv /var/lib; stat -c %a /var/lib; writes /srv /srv/c /var/lib')" \
    "/srv: c /var/lib: 700 /srv/c /var/lib"

# Links lead where they do for the service.
ln -s a /srv/link
written 'ReadOnlyPaths=/srv/link/in' "/ /etc /usr /boot /var/lib /tmp /home /root /srv/a /srv/b"
rm /srv/link

# What a service mounts is its own, or the machine's if its unit says so.
mounts() {
    same "a mount with $1" "$(as_service "$1" 'mount -t tmpfs tmpfs /srv/b && writes /srv/b')" /srv/b
    grep -q ' /srv/b ' /proc/mounts && echo outside && umount /srv/b
}
same "mounts of PrivateMounts=" "$(mounts PrivateMounts=yes)" ""
same "mounts of MountFlags=slave" "$(mounts MountFlags=slave)" ""
same "mounts of no sandbox" "$(mounts PrivateMounts=no)" outside
same "mounts without capabilities" "$(as_service 'CapabilityBoundingSet=~CAP_SYS_ADMIN' \
    'mount -t tmpfs tmpfs /srv/b 2> /dev/null || echo no')" no
