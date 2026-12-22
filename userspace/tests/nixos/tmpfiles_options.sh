# The options of systemd-tmpfiles that look at a configuration.
set -eu
base=/var/tmp/tmpfiles-options
rm -rf "$base"
mkdir -p "$base/locks" "$base/emptied" "$base/old" "$base/only" "$base/other"
cd "$base"
cat > rules.conf <<RULES
d $base/made 0750 9987 9988 -
f $base/file 0640 - - - hello
w $base/written - - - - abc
z $base/adjust 0601 - - -
r $base/lock
R $base/locks
D $base/emptied 0711 - - -
L $base/link - - - - file
p $base/pipe 0620 - - -
C $base/copy - - - - $base/source
d $base/old 0755 - - 0
d $base/only/in 0755 - - -
d $base/other/in 0755 - - -
RULES
touch adjust lock locks/file emptied/file old/file written source
chmod 0644 adjust

state() { find "$base" -printf '%p %y %m %U %G %s %l\n' | sort; }
before=$(state)

said=$(systemd-tmpfiles --dry-run --create --remove --clean "$base/rules.conf" 2>&1)
[ "$(state)" = "$before" ] || { echo "a dry run changed something"; state; exit 1; }
for line in \
    "Would create directory \"$base/made\"." \
    "Would create file \"$base/file\"." \
    "Would write to \"$base/written\"." \
    "Would change \"$base/adjust\" to mode 601." \
    "Would remove \"$base/lock\"." \
    "Would remove \"$base/locks\"." \
    "Would remove \"$base/locks/file\"." \
    "Would remove \"$base/emptied/file\"." \
    "Would create symlink \"$base/link\"." \
    "Would create FIFO \"$base/pipe\"." \
    "Would copy \"$base/source\" to \"$base/copy\"." \
    "Would remove \"$base/old/file\"."; do
    printf '%s\n' "$said" | grep -qxF "$line" || { echo "missing: $line"; echo "$said"; exit 1; }
done

shown=$(systemd-tmpfiles --cat-config "$base/rules.conf")
[ "$shown" = "# $base/rules.conf
$(cat rules.conf)" ] || { echo "$shown"; exit 1; }
[ "$(state)" = "$before" ]

systemd-tmpfiles --help | grep -q -- --exclude-prefix
systemd-tmpfiles --version | grep -q '^systemd '

systemd-tmpfiles --create --prefix "$base/only" --prefix "$base/other" \
    --exclude-prefix "$base/other" "$base/rules.conf"
[ -d only/in ]
[ ! -e other/in ]
[ ! -e made ]

rm -rf "$base"
