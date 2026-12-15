# Every unit the configuration starts has started.
said=$(systemctl --failed --no-legend --plain)
[ -z "$said" ] || { echo "$said"; exit 1; }
