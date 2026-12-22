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

# Two services share a directory that is the user's of one of them. A link
# that this user puts on the way to the directory of the other keeps what it
# leads to when the other stops.
service() {
    printf '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n%s\n' "$2" \
        > "/run/systemd/system/$1.service"
}
service upper 'User=user
RuntimeDirectory=both'
service lower 'RuntimeDirectory=both/way/last'
service linked 'RuntimeDirectory=roots/last'
systemctl daemon-reload
systemctl start lower.service
systemctl start upper.service
rm -rf /run/kept
mkdir -p /run/kept/last
echo it > /run/kept/last/file
same "the owner" "$(stat -c %U /run/both)" user
same "a link on the way" "$(as_service User=user \
    "mv /run/both/way /run/both/aside && ln -s /run/kept /run/both/way")" ""
systemctl stop lower.service
same "what the user's link leads to" "$(cat /run/kept/last/file)" it

# Without the link it goes, also if a directory on the way is root's.
same "the way back" "$(as_service User=user \
    "rm /run/both/way && mv /run/both/aside /run/both/way")" ""
systemctl start lower.service || fail "lower.service did not start"
chown root:root /run/both/way
systemctl stop lower.service
[ ! -e /run/both/way/last ] || fail "the directory below the user's is still there"

# A link that root made is followed.
mkdir /run/elsewhere
ln -s elsewhere /run/roots
systemctl start linked.service
[ -d /run/elsewhere/last ] || fail "no directory by way of root's link"
systemctl stop linked.service
[ ! -e /run/elsewhere/last ] || fail "the directory behind root's link is still there"
systemctl stop upper.service
rm -rf /run/kept /run/elsewhere /run/roots
(cd /run/systemd/system && rm upper.service lower.service linked.service)
systemctl daemon-reload
