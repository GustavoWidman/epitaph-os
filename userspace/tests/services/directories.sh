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

# A service does not start with a directory behind a user's link, or behind
# any link in a user's directory. What the link leads to is not moved, given
# away or written to on the way there, whichever setting asks for it.
scene() {
    rm -rf /var/lib/kept /var/lib/shared /var/lib/mine /var/lib/private/shared
    mkdir -p /var/lib/kept/old /var/lib/shared /var/lib/private/shared/way/link
    chmod 700 /var/lib/private
    echo it > /var/lib/kept/old/file
    ln -s /var/lib/private/shared/way/link /var/lib/kept/link
    ln -s /var/lib/kept /var/lib/shared/way
    chown user /var/lib/shared
    chown -h "$1" /var/lib/shared/way
}
kept() {
    find /var/lib/kept -exec stat -c '%n %F %U %a' {} + | sort
}
problems=
attempt() {
    scene "$1"
    before=$(kept)
    said=$(as_service "$2" :)
    case $said in
    "status "*) ;;
    *) problems="$problems
started by way of $1's link with $2: $said" ;;
    esac
    [ "$(kept)" = "$before" ] || problems="$problems
changed by way of $1's link with $2: $(kept)"
}
for owner in user root; do
    attempt $owner 'User=user
StateDirectory=shared/way/old'
    attempt $owner 'DynamicUser=yes
StateDirectory=shared/way/old'
    attempt $owner 'DynamicUser=yes
StateDirectory=shared/way/new'
    attempt $owner 'User=user
StateDirectory=shared/way/link'
    attempt $owner 'User=user
StateDirectory=mine:shared/way/new'
    attempt $owner 'User=user
PrivateTmp=yes
StateDirectory=mine:shared/way/new'
done
[ -z "$problems" ] || fail "$problems"
rm -rf /var/lib/kept /var/lib/shared /var/lib/mine /var/lib/private/shared
