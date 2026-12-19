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
