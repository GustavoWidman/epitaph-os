# logind gives a user who logs in over SSH a session, a directory for the run
# and a systemd of their own, and takes all of it away afterwards.
PATH=$PATH:/run/current-system/sw/bin
set -e
[ -e /tmp/key ] || ssh-keygen -q -t ed25519 -N '' -f /tmp/key
home=/home/visitor
mkdir -p $home/.ssh
cp /tmp/key.pub $home/.ssh/authorized_keys
chown -R visitor $home/.ssh
said=$(ssh -i /tmp/key -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR visitor@127.0.0.1 '
    loginctl show-session "$XDG_SESSION_ID" -p Name -p Remote -p Service -p State
    stat -c "%n %U %a" "$XDG_RUNTIME_DIR"
    systemctl --user is-system-running --wait
    systemd-run --user --wait --pipe -q sh -c "read -r group < /proc/self/cgroup; echo \$group"
') || { echo "$said"; loginctl; journalctl -b -u systemd-logind -u user@1000 --no-pager -n 20; exit 1; }
echo "$said"
[ "$(echo "$said" | sed 's,/run-.*,,')" = "Name=visitor
Remote=yes
Service=sshd
State=active
/run/user/1000 visitor 700
running
0::/user.slice/user-1000.slice/user@1000.service/app.slice" ]
tries=0
while [ -e /run/user/1000 ]; do
    tries=$((tries + 1))
    [ $tries -lt 60 ] || { loginctl list-sessions; echo "the user is still there"; exit 1; }
    sleep 0.5
done
