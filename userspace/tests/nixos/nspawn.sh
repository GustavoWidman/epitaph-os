# systemd-nspawn has the scope of a container name it as the controller, so a
# stop of the scope asks systemd-nspawn to end the container.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
root=/run/nspawn-root
mkdir -p "$root/usr" "$root/nix/store"
trap 'systemctl stop "$unit" || :; rm -rf "$root"' EXIT
sleep=$(realpath /run/current-system/sw/bin/sleep)

# The second one tells machined of its container.
scope=guest.scope
for register in no yes; do
    unit=nspawn-$register.service
    systemd-run --quiet --unit="$unit" -p Type=notify -p TimeoutStartSec=30 \
        systemd-nspawn --quiet --register="$register" --machine=guest \
        --directory="$root" --bind-ro=/nix/store "$sleep" 1000 || {
        journalctl --no-pager -u "$unit"
        exit 1
    }
    systemctl show -P Controller "$scope" | grep '^:'
    timeout 20 systemctl stop "$scope"
    i=0
    while systemctl is-active --quiet "$unit"; do
        i=$((i + 1))
        [ "$i" -lt 100 ] || { systemctl status --no-pager "$unit"; exit 1; }
        sleep 0.1
    done
    [ "$(systemctl show -P ActiveState "$scope")" = inactive ]
    journalctl --no-pager -u "$unit" | grep "Container termination requested"
done
