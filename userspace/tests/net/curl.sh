# nixpkgs curl fetches the 16 MiB file of xtask's HTTP server on the host,
# whose MD5 xtask wrote to /etc/test-net, and prints its rate like
# `nix::bench` as `bench curl_16mib <MiB/s> MiB/s`.
PATH=/nix/profile/bin:/bin
. /etc/test-net
console=/dev/console
[ -w "$console" ] || console=/dev/stderr
url="http://$host:$http_port$big_path"
speed=$(curl -sS -o /tmp/big -w '%{speed_download}' "$url") || {
    echo "curl $url failed" >&2
    exit 1
}
got=$(busybox md5sum /tmp/big)
rm /tmp/big
if [ "${got%% *}" != "$big_md5" ]; then
    echo "$url has md5 ${got%% *}, xtask serves $big_md5" >&2
    exit 1
fi
echo "bench curl_16mib $(( ${speed%.*} / 1048576 )) MiB/s" > "$console"
