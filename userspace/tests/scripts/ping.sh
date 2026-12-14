# busybox ping of both loopback addresses: one echo request each, one reply.
for applet in ping ping6; do
    command -v "$applet" >/dev/null || { echo "busybox has no $applet" >&2; exit 77; }
done
check() {
    out=$("$1" -c 1 -W 2 "$2" 2>&1)
    case "$out" in
    *"1 packets received"*) ;;
    *) echo "$1 -c 1 -W 2 $2 printed: $out" >&2; exit 1 ;;
    esac
}
check ping 127.0.0.1
check ping6 ::1
