#!/bin/sh
# Run on the compiled test system with the trial as the namespace root.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
test "$(findmnt -n -M / -o FSTYPE)" = overlay
test "$(nsenter -t 1 -m findmnt -n -M / -o FSTYPE)" = overlay
grep -q ' /usr/lib/epitaph .* - ext4 ' /proc/1/mountinfo
/usr/lib/epitaph/confirm
/usr/lib/epitaph/confirm
test "$(cat /proc/sys/kernel/epitaph_trial)" = 0
echo persistent >/srv/beside/written
echo temporary >/etc/beside-volatile
