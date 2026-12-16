# tailscaled answers, with nobody logged in, and has made its interface.
PATH=$PATH:/run/current-system/sw/bin
said=$(tailscale status --json | jq -r .BackendState)
echo "$said"
[ "$said" = NeedsLogin ] || { journalctl -b -u tailscaled --no-pager -n 30; exit 1; }
tailscale status --json | jq -e '.TUN == true' > /dev/null || exit 1
[ -d /sys/class/net/tailscale0/queues/rx-0 ] && [ -d /sys/class/net/tailscale0/queues/tx-0 ]
