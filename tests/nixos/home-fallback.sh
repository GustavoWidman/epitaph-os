# A Home Manager helper that never ends must leave the home to its service.
set -eu
unit=home-manager-reader.service
journalctl --sync
journalctl -b --no-pager -o cat |
    grep -F 'Home Manager for reader: killed, as it was not done after 5s'
if pgrep -f home-activate; then
    echo "a helper still runs"
    exit 1
fi
for _ in $(seq 300); do
    case $(systemctl show -P ActiveState "$unit") in
        active | failed) break ;;
    esac
    sleep 0.1
done
test "$(systemctl show -P ActiveState "$unit")" = active
test "$(systemctl show -P ExecMainPID "$unit")" -gt 0
test "$(cat /home/reader/note)" = managed
test "$(readlink -e /home/reader/.local/state/home-manager/gcroots/current-home)" = \
    "$(readlink -e /etc/test-home)"
