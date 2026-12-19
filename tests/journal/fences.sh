# Measure the journal volume without any other writers on it.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
exec >/dev/console 2>&1
journalctl --relinquish-var
mkdir /run/fences
mount -t ext4 -L journal /run/fences
(cd /run/fences && /usr/lib/epitaph/journal-fences)
umount /run/fences
