# A NixOS system has journal files without a word on the kernel's command line,
# and journalctl answers from them.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
if grep -q epitaph.journal-writer /proc/cmdline; then exit 1; fi
tag=default-$$
printf '%s\n' needle-in-the-files | systemd-cat -t "$tag"
journalctl --sync
test -s "/var/log/journal/$(cat /etc/machine-id)/system.journal"
journalctl -b -t "$tag" -o short-precise |
    grep -E '^[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8}\.[0-9]{6} .*needle-in-the-files$'
test "$(journalctl -b -t "$tag" --grep 'needle-in-the' -o cat)" = needle-in-the-files
journalctl -u sshd.service --since '1 hour ago' -o cat | grep -q 'Server listening'
