# systemctl and journalctl say how the system and its services are.
check() {
    grep -q "$1" /tmp/said || { cat /tmp/said; echo "no line matches: $1"; exit 1; }
}
systemctl status nginx --no-pager > /tmp/said || { cat /tmp/said; echo "status $?"; exit 1; }
check '● nginx.service - Nginx Web Server'
check ' Loaded: loaded (.*/nginx.service'
check ' Active: active (running) since '
check " Main PID: $(cat /run/nginx/nginx.pid) (nginx)"
check 'nginx: worker process'

journalctl -u sshd --no-pager > /tmp/said
check 'sshd\[[0-9]*\]: Server listening on 0.0.0.0 port 22'
systemctl show nginx -p User,Type,MainPID > /tmp/said
check '^User=nginx$'
check "^MainPID=$(cat /run/nginx/nginx.pid)$"
systemctl is-active sshd nginx multi-user.target

# Like a log collector, this unit needs the journal socket and reads as a
# member of systemd-journal.
systemctl start journal-reader
journalctl --no-pager -u journal-reader -o cat > /tmp/said
check '^journal-reader-ready$'
