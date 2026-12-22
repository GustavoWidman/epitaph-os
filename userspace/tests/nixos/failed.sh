# Every unit the configuration starts has started. The journal says what
# those said that have not.
export PATH=/run/current-system/sw/bin:$PATH
said=$(systemctl --failed --no-legend --plain)
[ -z "$said" ] && exit
journalctl --sync
echo "$said" | while read -r unit _; do
    systemctl show -p Id -p Result -p ExecMainCode -p ExecMainStatus "$unit"
    journalctl -b -u "$unit" --no-pager
done
echo "$said"
exit 1
