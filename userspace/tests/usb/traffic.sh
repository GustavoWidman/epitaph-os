# Time one HTTP stream and count guest CPU ticks and Ethernet frames.
set -eu
PATH=/nix/profile/bin:/bin
. /etc/test-net
ticks() { awk '/^cpu /{print $2+$3+$4+$7+$8;exit}' /proc/stat; }
frames() { awk '/eth0:/{print $3+$11}' /proc/net/dev; }
url="http://$host:$http_port$big_path"
data=/tmp/usb-data
trap 'rm -f "$data"' EXIT
for direction in download upload; do
    before=$(ticks)
    packets=$(frames)
    if [ "$direction" = download ]; then
        rate=$(curl -fsS -w '%{speed_download}' -o "$data" "$url")
    else
        rate=$(curl -fsS -w '%{speed_upload}' -H 'Expect:' -T "$data" -o /dev/null "$url")
    fi
    elapsed=$(($(ticks) - before))
    count=$(($(frames) - packets))
    awk -v dir="$direction" -v rate="$rate" -v ticks="$elapsed" -v count="$count" 'BEGIN {
        printf "bench usb_%s %.3f MiB/s\n", dir, rate / 1048576
        printf "bench usb_%s_cpu %.3f s/GiB\n", dir, ticks * 64 / 100
        printf "usb %s %d frames\n", dir, count
    }' >/dev/console
    [ "$direction" != download ] || [ "$(busybox md5sum "$data" | cut -d" " -f1)" = "$big_md5" ]
done
