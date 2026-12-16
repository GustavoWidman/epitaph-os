# tailscaled answers, with nobody logged in, and has made its interface.
PATH=$PATH:/run/current-system/sw/bin
said=$(tailscale status --json | jq -r .BackendState)
echo "$said"
[ "$said" = NeedsLogin ] || { journalctl -b -u tailscaled --no-pager -n 30; exit 1; }
