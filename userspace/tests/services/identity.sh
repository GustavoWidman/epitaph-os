# A service runs as the user and within the limits its unit names.
. /usr/lib/epitaph/lib

systemctl start identity.service || fail "identity.service did not start"
seen=/run/identity/seen
field() {
    same "$1" "$(sed -n "s/^$1[:[:space:]][[:space:]]*//p" $seen | tr -s '\t ' '  ' | sed 's/ *$//')" "$2"
}
field Uid "1000 1000 1000 1000"
field Gid "1000 1000 1000 1000"
field Groups "5 1000"
field CapBnd 0000000000000401
field CapAmb 0000000000000400
field CapEff 0000000000000400
field NoNewPrivs 1
field Seccomp 2
field nofile 100
field nice 5
field oom 100
field pwd /tmp
field words "two words"
field unit identity.service
same "who a service of root is" "$(as_service '' 'echo $USER ${LOGNAME-none} ${HOME-none} ${SHELL-none}')" \
    "root none none none"
same "who a service of a user is" "$(as_service User=user 'echo $USER $LOGNAME $HOME')" \
    "user user $(sed -n 's/^user:.*:\(.*\):.*/\1/p' /etc/passwd)"
grep -q -i '^mount .*domain' $seen || fail "$(grep '^mount' $seen)"
same "the mode of its file" "$(stat -c '%a %u' $seen)" "600 1000"
same "the mode of its directory" "$(stat -c '%a %u' /run/identity)" "755 1000"
systemctl stop identity.service
[ ! -e /run/identity ] || fail "its directory is still there"

systemctl start nobody-there.service 2> /dev/null && fail "it started without its user"
property nobody-there.service ExecMainStatus 217
[ ! -e /run/nobody-there ] || fail "it ran without its user"
