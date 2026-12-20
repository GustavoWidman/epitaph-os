# Both managers install agenix's secrets before the accounts.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
owners() { stat -c '%a:%U:%G' "$@"; }

mounts=$(grep ' /run/agenix\.d ' /proc/mounts)
test "$(echo "$mounts" | wc -l)" = 1
set -- $mounts
test "$3" = tmpfs
options=",$4,"
for option in nodev nosuid mode=751; do
    case $options in *",$option,"*) ;; *) echo "missing $option in $4"; exit 1 ;; esac
done
# Epitaph never swaps tmpfs pages, so it accepts noswap without showing it.
if [ -e /proc/modules ]; then
    case $options in *,noswap,*) ;; *) echo "missing noswap in $4"; exit 1 ;; esac
fi

test "$(readlink /run/agenix)" = /run/agenix.d/1
test "$(ls /run/agenix.d)" = 1
test "$(owners /run/agenix.d /run/agenix.d/1)" = "$(printf '751:root:keys\n751:root:keys')"
test "$(cat /run/agenix/default)" = "default secret"
test "$(owners /run/agenix.d/1/default)" = 400:root:root
test ! -L /var/lib/agenix-test/copied
test "$(cat /var/lib/agenix-test/copied)" = "copied secret"
test "$(owners /var/lib/agenix-test/copied)" = 400:root:root
test "$(readlink /var/lib/agenix-test/linked)" = /run/agenix/linked
test "$(cat /var/lib/agenix-test/linked)" = "linked secret"
test "$(owners /run/agenix.d/1/owned)" = 440:agenix-owner:agenix-test
test "$(cat /run/agenix/owned)" = "owned secret"
test "$(cat /run/agenix/ssh)" = "ssh secret"
test "$(owners /run/agenix.d/1/ssh)" = 400:root:root
test "$(sed -n 's/^agenix-login:\([^:]*\):.*/\1/p' /etc/shadow)" = "$(cat /run/agenix/password)"
test -z "$(find /run/agenix.d /var/lib/agenix-test -name '*.tmp')"
# The compiled disk decrypts with the helper beside the manager.
if [ "$(cat /etc/test-suite)" = nixos ]; then
    test -x /usr/lib/epitaph/agenix-decrypt
fi
