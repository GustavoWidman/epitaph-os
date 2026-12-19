# The packaged reader is independent of the writer under test.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
reader=/etc/epitaph/journalctl
if [ ! -x "$reader" ]; then reader=$(command -v journalctl); fi
dir=$(mktemp -d /var/tmp/journal.XXXXXX)
trap 'rm -rf "$dir"' EXIT
/usr/lib/epitaph/journal-files "$dir" "$reader"
