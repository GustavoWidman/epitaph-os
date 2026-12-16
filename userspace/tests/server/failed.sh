# Every unit the configuration starts has started.
said=$(systemctl --failed --no-legend --plain)
[ -z "$said" ] && exit 0
echo "$said"
for unit in $(echo "$said" | cut -d' ' -f1); do
    journalctl -b -u "$unit" --no-pager -n 15
done
exit 1
