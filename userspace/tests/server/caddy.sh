# Caddy issues a local certificate and proxies an HTTPS request to nginx.
PATH=$PATH:/run/current-system/sw/bin
ca=/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt
said=$(curl -fsS --cacert "$ca" --resolve localhost:8443:127.0.0.1 \
    --retry 5 --retry-all-errors --retry-delay 1 --max-time 5 https://localhost:8443/) || {
    journalctl -b -u caddy --no-pager -n 20
    exit 1
}
[ "$said" = hidden ]
