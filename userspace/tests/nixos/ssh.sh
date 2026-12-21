# sshd logs an ordinary user in by a key.
set -e
[ -e /tmp/key ] || ssh-keygen -q -t ed25519 -N '' -f /tmp/key
home=/home/visitor
mkdir -p $home/.ssh
cp /tmp/key.pub $home/.ssh/authorized_keys
chown -R visitor $home/.ssh
said=$(ssh -i /tmp/key -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    visitor@127.0.0.1 'id -un; id -u; pwd')
echo "$said"
[ "$said" = "visitor
1000
$home" ]
# What sshd does for it is in the log of its unit.
journalctl --sync
journalctl -u sshd -o cat | grep 'Accepted publickey for visitor'
