# The root is the ext4 partition, mounted read-only: changes to it fail with
# EROFS, while /tmp, a tmpfs, takes writes.
fail() { echo "$*" >&2; exit 1; }

grep -q '^/dev/vda1 / ext4 ro[, ]' /proc/mounts || fail "/proc/mounts has no read-only ext4 root on /dev/vda1: $(cat /proc/mounts)"
[ "$(stat -f -c %t /)" = ef53 ] || fail "statfs type of / is $(stat -f -c %t /)"
for change in "touch /fixtures/new" "mkdir /fixtures/new" "rm /fixtures/files/small" \
    "mv /fixtures/files/small /fixtures/files/moved" "ln -s small /fixtures/files/link" \
    "chmod 600 /fixtures/files/small" "sh -c 'echo x >> /fixtures/files/small'"; do
    out=$(eval "$change" 2>&1) && fail "$change succeeded"
    case $out in
    *"Read-only file system"*) ;;
    *) fail "$change failed otherwise: $out" ;;
    esac
done
echo written > /tmp/probe && [ "$(cat /tmp/probe)" = written ] || fail "cannot write /tmp"
