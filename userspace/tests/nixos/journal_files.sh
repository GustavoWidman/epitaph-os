# The packaged reader is independent of the writer under test.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
reader=/etc/epitaph/journalctl
if [ ! -x "$reader" ]; then reader=$(command -v journalctl); fi
dir=$(mktemp -d /var/tmp/journal.XXXXXX)
trap 'rm -rf "$dir"' EXIT
/usr/lib/epitaph/journal-files "$dir" "$reader"
# Produce a closed, compressed file with the same systemd as journalctl.
mkdir "$dir/history"
systemd=$(dirname "$(dirname "$(readlink -f /etc/reference-tmpfiles)")")
{
    printf '__REALTIME_TIMESTAMP=1770000000000000\n__MONOTONIC_TIMESTAMP=2000\nMESSAGE=from-systemd\nPAYLOAD='
    printf '%04096d' 1
    printf '\n_BOOT_ID=%s\n\n' "$(tr -d '-' </proc/sys/kernel/random/boot_id)"
} > "$dir/export"
"$systemd/lib/systemd/systemd-journal-remote" --split-mode=none --compress=yes \
    --output="$dir/history/system.journal" "$dir/export"
/usr/lib/epitaph/journal-files "$dir/history" "$reader" history
mkdir "$dir/storage"
chmod 755 "$dir" "$dir/storage"
/usr/lib/epitaph/journal-files "$dir/storage" "$reader" storage
machine=$(cat /etc/machine-id)
check_access() {
    uid=$1
    groups=$2
    file=$3
    expected=$4
    actual=no
    if setpriv --reuid "$uid" --regid users "$groups" sh -c 'exec 3<"$1"' sh "$file" 2>/dev/null; then
        actual=yes
    fi
    if [ "$actual" != "$expected" ]; then
        echo "uid $uid $groups read $file = $actual (wanted $expected)"
        exit 1
    fi
    if setpriv --reuid "$uid" --regid users "$groups" sh -c 'exec 3>>"$1"' sh "$file" 2>/dev/null; then
        echo "uid $uid $groups could write $file"
        exit 1
    fi
}
for file in "$dir/storage/var/log/journal/$machine/"*.journal "$dir/storage/run/log/journal/$machine/system.journal"; do
    check_access 1002 --groups=systemd-journal "$file" yes
    check_access 1002 --clear-groups "$file" no
    for uid in 1000 1001; do
        case "${file##*/}" in
            user-"$uid".journal|user-"$uid"@*.journal) own=yes ;;
            *) own=no ;;
        esac
        check_access "$uid" --clear-groups "$file" "$own"
    done
done
check_access 1000 --groups=systemd-journal "$dir/storage/isolated/var/log/journal/$machine/system.journal" no
fallback="$dir/storage/fallback/var/log/journal/$machine/system.journal"
check_access 1000 --clear-groups "$fallback" no
check_access 1002 --groups=systemd-journal "$fallback" yes
for file in "$dir/storage/admin/var/log/journal/$machine/"*.journal; do
    check_access 1003 --clear-groups "$file" yes
    check_access 1002 --clear-groups "$file" no
    check_access 1002 --groups=systemd-journal "$file" yes
done
user="$dir/storage/var/log/journal/$machine/user-1000.journal"
test "$(setpriv --reuid 1000 --regid users --clear-groups "$reader" --file="$user" -o cat)" = store-107
