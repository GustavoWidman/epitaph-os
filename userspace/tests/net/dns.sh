# glibc's resolver, told to ask 10.0.2.100 over TCP, resolves the one name
# xtask's DNS server knows for nixpkgs curl, through the guestfwd QEMU
# makes to it, and finds no other name. /etc/resolv.conf is the lease's
# again afterwards. curl asks for IPv4 addresses only: for both kinds it makes
# two connections at once, and QEMU passes on one at a time.
PATH=/nix/profile/bin:/bin
. /etc/test-net
if [ -e /etc/resolv.conf ]; then
    cp /etc/resolv.conf /tmp/resolv.conf.lease
    trap 'cat /tmp/resolv.conf.lease > /etc/resolv.conf; rm /tmp/resolv.conf.lease' EXIT
else
    trap 'rm /etc/resolv.conf' EXIT
fi
printf 'nameserver %s\noptions use-vc\n' "$dns_server" > /etc/resolv.conf
url="http://$dns_name:$http_port$small_path"
got=$(curl -4 -sS "$url" 2>&1) || { echo "curl $url failed: $got" >&2; exit 1; }
[ "$got" = "$small" ] || { echo "curl $url printed: $got" >&2; exit 1; }
out=$(curl -4 -sS "http://nothing.epitaph.test:$http_port/" 2>&1) && {
    echo "nothing.epitaph.test resolved: $out" >&2
    exit 1
}
case "$out" in
*"Could not resolve host"*) ;;
*) echo "curl of nothing.epitaph.test printed: $out" >&2; exit 1 ;;
esac
