# Ctrl-Alt-Del starts the target that the system has for it.
. /usr/lib/epitaph/lib

# The kernel leaves the keys to the manager.
setting=/proc/sys/kernel/ctrl-alt-del
[ ! -e "$setting" ] || same "what the kernel does by itself" "$(cat "$setting")" 0

printf '[Unit]\nDescription=What the keys ask for\n' > /run/systemd/system/ctrl-alt-del.target
systemctl daemon-reload
property ctrl-alt-del.target ActiveState inactive
kill -INT 1
until_ is ctrl-alt-del.target active
systemctl stop ctrl-alt-del.target
rm /run/systemd/system/ctrl-alt-del.target
systemctl daemon-reload
