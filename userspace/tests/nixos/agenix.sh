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
# The compiled disk decrypts with the helper beside the manager, which made
# the disk's own identity at its first boot.
if [ "$(cat /etc/test-suite)" = nixos ]; then
    helper=/usr/lib/epitaph/agenix-decrypt
    test -x "$helper"
    key=/etc/age/test_key
    test "$(owners /etc/age "$key" "$key.pub")" = "$(printf '755:root:root\n400:root:root\n444:root:root')"
    test "$(age-keygen -y "$key")" = "$(cat "$key.pub")"
    sed -n 1p "$key" | grep -Eq '^# created: [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$'
    test "$(sed -n 2p "$key")" = "# public key: $(cat "$key.pub")"
    sed -n 3p "$key" | grep -q '^AGE-SECRET-KEY-PQ-1'
    test "$(wc -l < "$key")" = 3
    test -z "$(find /etc/age -name '.*')"
    # The next boot keeps the key and its public file.
    before=$(sha256sum "$key" "$key.pub"; stat -c %i "$key" "$key.pub")
    test "$("$helper" 1 --create "$key" "$key.pub" --)" = "$(printf 'complete\nok')"
    test "$(sha256sum "$key" "$key.pub"; stat -c %i "$key" "$key.pub")" = "$before"
    # A missing public file is written again, the same.
    rm "$key.pub"
    "$helper" 1 --create "$key" "$key.pub" -- > /dev/null
    test "$(sha256sum "$key" "$key.pub")" = "$(echo "$before" | head -n 2)"
    test "$(owners "$key.pub")" = 444:root:root
fi
