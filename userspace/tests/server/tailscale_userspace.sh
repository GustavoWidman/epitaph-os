# In userspace networking mode tailscaled serves its own control socket
# without opening a TUN device, even alongside a daemon that owns one.
PATH=$PATH:/run/current-system/sw/bin
set -e
socket=/run/tailscale-userspace.sock
systemd-run --quiet --unit=tailscale-userspace --property=PrivateDevices=yes \
    "$(command -v tailscaled)" --tun=userspace-networking --state=mem: --socket="$socket" --no-logs-no-support
trap 'systemctl stop tailscale-userspace' EXIT
for _ in $(seq 50); do
    state=$(tailscale --socket="$socket" status --json 2>/dev/null | jq -r '[.BackendState, .TUN] | @tsv')
    [ "$state" = "$(printf 'NeedsLogin\tfalse')" ] && exit 0
    sleep 0.1
done
journalctl -b -u tailscale-userspace -n 20 --no-pager
exit 1
