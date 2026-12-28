# A service gets a user that exists only while it runs, and finds the files it
# left behind again.
. /usr/lib/epitaph/lib

unit='DynamicUser=yes
StateDirectory=dynamic:named
RuntimeDirectory=dynamic'
same "what it may" "$(as_service "$unit" '[ "$(id -u)" -ge 61184 ] && [ "$(id -u)" -le 65519 ] && echo dynamic
writes /run $STATE_DIRECTORY /var/lib/named $RUNTIME_DIRECTORY /tmp /var/tmp /usr /home
grep -o "NoNewPrivs:.1" /proc/self/status
probe setuid:/tmp
echo kept > /var/lib/dynamic/file; touch /tmp/outside-dynamic
ls /var/lib/private')" \
    "dynamic /var/lib/dynamic /var/lib/named /run/dynamic /tmp /var/tmp NoNewPrivs: 1 EPERM dynamic"
[ ! -e /tmp/outside-dynamic ] || fail "its /tmp is the machine's"
[ ! -e /run/dynamic ] || fail "its runtime directory is still there"
same "where its state is" "$(readlink /var/lib/dynamic) $(stat -c %a /var/lib/private)" "private/dynamic 700"
same "what it finds again" "$(as_service "$unit" 'cat /var/lib/dynamic/file; echo more >> /var/lib/dynamic/file')" kept

# The state moves when the unit gets or loses a user of its own.
same "what a user that stays finds" "$(as_service 'User=user
StateDirectory=dynamic' 'cat /var/lib/dynamic/file; writes /var/lib/dynamic')" "kept more /var/lib/dynamic"
[ ! -L /var/lib/dynamic ] || fail "the state is still the dynamic user's"
same "what it finds in the end" "$(as_service "$unit" 'cat /var/lib/dynamic/file; writes /var/lib/dynamic')" \
    "kept more /var/lib/dynamic"

# Its user has no home and no shell to speak of.
same "who it is" "$(as_service "$unit" 'echo $USER $LOGNAME ${HOME-none} ${SHELL-none}')" \
    "try try none none"
