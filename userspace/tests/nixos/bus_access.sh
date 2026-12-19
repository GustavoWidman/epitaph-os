# Read a unit as an ordinary user, then try to start it.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
visitor() {
    setpriv --reuid visitor --regid users --clear-groups busctl --allow-interactive-authorization=no call \
        org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager "$@"
}
visitor GetUnit s nginx.service | grep -F '/org/freedesktop/systemd1/unit/nginx_2eservice'
if error=$(SYSTEMD_LOG_LEVEL=debug visitor StartUnit ss nginx.service replace 2>&1); then
    echo "visitor could start nginx"
    exit 1
fi
echo "$error"
echo "$error" | grep -F "error-name=org.freedesktop.DBus.Error.AccessDenied "
