# The user of a service may search the service's directories from the moment
# they are there, also in a program that is not the service's.
. /usr/lib/epitaph/lib

cat > /run/systemd/system/look.service << 'UNIT'
[Service]
User=user
ExecStart=/usr/lib/epitaph/peer look /run/fresh/nothing
StandardOutput=truncate:/run/looked
UNIT
cat > /run/systemd/system/fresh.service << 'UNIT'
[Unit]
StartLimitIntervalSec=0
[Service]
Type=oneshot
User=user
RuntimeDirectory=fresh
RuntimeDirectoryMode=0750
ExecStart=/bin/stat -c "%%a %%U" /run/fresh
StandardOutput=truncate:/run/fresh-said
UNIT
systemctl daemon-reload
systemctl start look.service
until_ grep -q looks /run/looked
for i in $(seq 200); do
    systemctl start fresh.service || fail "round $i failed"
    [ ! -e /run/fresh ] || fail "the directory is still there"
done
systemctl stop look.service
same "the directory" "$(cat /run/fresh-said)" "750 user"
same "what the user was told" "$(sort /run/looked | uniq -c | sed 's/^ *//')" "1 looks"
same "what is left" "$(ls -A /run | grep '^\.fresh')" ""
rm /run/looked /run/fresh-said /run/systemd/system/look.service /run/systemd/system/fresh.service
systemctl daemon-reload
