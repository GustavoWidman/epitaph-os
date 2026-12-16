# Restic restores the contents, names and metadata of an ext4 tree.
PATH=$PATH:/run/current-system/sw/bin
set -e
umask 077
cat /proc/sys/kernel/random/uuid > /run/backup-password
mkdir -p /srv/archive
cd /srv/archive
dd if=/dev/urandom of=data bs=1M count=2 status=none
chmod 640 data
ln data other
ln -s data current
sha256sum data > /run/checksum
systemctl start restic-backups-local || {
    journalctl -b -u restic-backups-local --no-pager -n 20
    exit 1
}
rm data other current
restic-local restore latest --target /tmp/restored --verify
cd /tmp/restored/srv/archive
sha256sum -c /run/checksum
[ "$(stat -c %a data)" = 640 ]
[ data -ef other ]
[ "$(readlink current)" = data ]
