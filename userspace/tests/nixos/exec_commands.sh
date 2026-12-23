# The command lines of a unit and how each ran last, as `systemctl show` prints
# them and the bus gives them, with either manager. The expected words are those
# that systemd prints for the same units.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
bin=/run/current-system/sw/bin
units=/run/systemd/system
fail() {
    echo "$*"
    exit 1
}
same() { [ "$2" = "$3" ] || fail "$1: '$2' is not '$3'"; }
show() { systemctl show -P "$1" "$2"; }
trap 'systemctl stop cmd-keeper.service cmd-words.service cmd-main.service cmd-hooks.socket || true
    systemctl reset-failed cmd-stops.service || true
    rm -f $units/cmd-*
    systemctl daemon-reload' EXIT
mkdir -p $units

cat > $units/cmd-words.service <<UNIT
[Service]
Type=oneshot
RemainAfterExit=yes
ExecCondition=$bin/true
ExecStartPre=-$bin/false
ExecStart=$bin/echo "two words" 'single' a\ b "q\"uote" \$\$HOME \${nothing}
ExecStart=@$bin/bash other -c true
ExecStart=+$bin/true ; :$bin/echo \$HOME
ExecStart=!$bin/true
ExecStart=-@$bin/bash named -c "exit 3"
ExecStart=-$bin/bash -c "kill -TERM \$\$\$\$"
ExecStartPost=|echo through a shell
ExecStartPost=@|echo as at a login
ExecReload=$bin/true
ExecStop=$bin/true
ExecStopPost=-$bin/false
UNIT
cat > $units/cmd-stops.service <<UNIT
[Service]
Type=oneshot
ExecStart=$bin/false
ExecStart=$bin/true
UNIT
printf '[Service]\nExecStartPre=%s/true\nExecStart=%s/sleep 600\n' $bin $bin > $units/cmd-main.service
printf '[Service]\nExecStart=%s/true\n' $bin > $units/cmd-idle.service
printf '[Socket]\nListenStream=/run/cmd-hooks\nExecStartPre=%s/true\nExecStopPost=-%s/false\n' \
    $bin $bin > $units/cmd-hooks.socket
printf '[Service]\nExecStart=%s/true\n' $bin > $units/cmd-hooks.service
# systemd forgets a unit that nothing refers to, and how its commands went.
printf '[Unit]\nAfter=cmd-words.service cmd-hooks.socket\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s/true\n' \
    $bin > $units/cmd-keeper.service
systemctl daemon-reload
systemctl start cmd-keeper.service

# What differs from run to run: moments and processes that there are.
steady() {
    sed -E 's/(start|stop)_time=\[[^]]*[0-9][^]]*\]/\1_time=[then]/g; s/pid=[1-9][0-9]*/pid=some/g' |
        sed "s:$bin/::g"
}
lines() { show "$1" "$2" | steady; }
# The same of what busctl prints: after the words come four moments, the
# process, how it ended and with what.
property() {
    path=$(busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager LoadUnit s "$2" | cut -d'"' -f2)
    busctl get-property org.freedesktop.systemd1 "$path" "org.freedesktop.systemd1.$3" "$1" |
        sed -E 's/ [1-9][0-9]{5,}/ T/g; s/(( (T|0)){4}) [1-9][0-9]*/\1 P/g' | sed "s:$bin/::g"
}
ran='start_time=[then] ; stop_time=[then] ; pid=some ; code=exited ; status=0'
never='start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0'
of() { echo "{ path=$1 ; argv[]=$2 ; ignore_errors=$3 ; $4 }"; }
ex() { echo "{ path=$1 ; argv[]=$2 ; flags=$3 ; $4 }"; }

# A unit that has not run.
same "idle" "$(lines ExecStart cmd-idle.service)" "$(of true true no "$never")"
same "idle, with flags" "$(lines ExecStartEx cmd-idle.service)" "$(ex true true '' "$never")"
same "no commands" "$(systemctl show -p ExecReload -p ExecStartPre cmd-idle.service)" ""
same "idle on the bus" "$(property ExecStart cmd-idle.service Service)" \
    'a(sasbttttuii) 1 "true" 1 "true" false 0 0 0 0 0 0 0'
same "no commands on the bus" "$(property ExecStop cmd-idle.service Service)" \
    'a(sasbttttuii) 0'

systemctl start cmd-words.service
three='start_time=[then] ; stop_time=[then] ; pid=some ; code=exited ; status=3'
one='start_time=[then] ; stop_time=[then] ; pid=some ; code=exited ; status=1'
killed='start_time=[then] ; stop_time=[then] ; pid=some ; code=killed ; status=15/TERM'
same "condition" "$(lines ExecCondition cmd-words.service)" "$(of true true no "$ran")"
same "before" "$(lines ExecStartPre cmd-words.service)" "$(of false false yes "$one")"
words='echo two words single a\ b q"uote $$HOME ${nothing}'
same "each of a oneshot" "$(lines ExecStart cmd-words.service)" \
    "$(of echo "$words" no "$ran")
$(of bash 'other -c true' no "$ran")
$(of true true no "$ran")
$(of echo 'echo $HOME' no "$ran")
$(of true true no "$ran")
$(of bash 'named -c exit 3' yes "$three")
$(of bash 'bash -c kill -TERM $$$$' yes "$killed")"
same "their flags" "$(lines ExecStartEx cmd-words.service)" \
    "$(ex echo "$words" '' "$ran")
$(ex bash 'other -c true' '' "$ran")
$(ex true true privileged "$ran")
$(ex echo 'echo $HOME' no-env-expand "$ran")
$(ex true true no-setuid "$ran")
$(ex bash 'named -c exit 3' ignore-failure "$three")
$(ex bash 'bash -c kill -TERM $$$$' ignore-failure "$killed")"
same "through a shell" "$(lines ExecStartPost cmd-words.service)" \
    "$(of /bin/sh 'sh echo through a shell' no "$ran")
$(of /bin/sh '-sh echo as at a login' no "$ran")"
same "through a shell, with flags" "$(lines ExecStartPostEx cmd-words.service)" \
    "$(ex /bin/sh 'sh echo through a shell' via-shell "$ran")
$(ex /bin/sh '-sh echo as at a login' via-shell "$ran")"
same "not reloaded yet" "$(lines ExecReload cmd-words.service)" "$(of true true no "$never")"
same "not stopped yet" "$(lines ExecStop cmd-words.service)" "$(of true true no "$never")"

# The words of a command keep their spaces and quotes on the bus.
same "words on the bus" \
    "$(property ExecStart cmd-words.service Service | cut -d' ' -f1-12)" \
    'a(sasbttttuii) 7 "echo" 7 "echo" "two words" "single" "a\\ b" "q\"uote" "$$HOME"'
same "one that was skipped over" "$(property ExecStartPre cmd-words.service Service)" \
    'a(sasbttttuii) 1 "false" 1 "false" true T T T T P 1 1'
same "with flags on the bus" "$(property ExecStartPreEx cmd-words.service Service)" \
    'a(sasasttttuii) 1 "false" 1 "false" 1 "ignore-failure" T T T T P 1 1'
same "shell on the bus" "$(property ExecStartPostEx cmd-words.service Service)" \
    'a(sasasttttuii) 2 "/bin/sh" 5 "sh" "echo" "through" "a" "shell" 1 "via-shell" T T T T P 1 0 "/bin/sh" 6 "-sh" "echo" "as" "at" "a" "login" 1 "via-shell" T T T T P 1 0'

systemctl reload cmd-words.service
same "reloaded" "$(lines ExecReload cmd-words.service)" "$(of true true no "$ran")"
systemctl stop cmd-words.service
same "stopped" "$(lines ExecStop cmd-words.service)" "$(of true true no "$ran")"
same "after the stop" "$(lines ExecStopPost cmd-words.service)" "$(of false false yes "$one")"

# What follows a command that failed does not run.
! systemctl start cmd-stops.service 2> /dev/null || fail "cmd-stops started"
same "after a failure" "$(lines ExecStart cmd-stops.service)" \
    "$(of false false no "$one")
$(of true true no "$never")"

# The process that runs, and the moments that the unit says too.
systemctl start cmd-main.service
running='start_time=[then] ; stop_time=[n/a] ; pid=some ; code=(null) ; status=0/0'
same "running" "$(lines ExecStart cmd-main.service)" "$(of sleep 'sleep 600' no "$running")"
line=$(show ExecStart cmd-main.service)
case $line in
*"start_time=[$(show ExecMainStartTimestamp cmd-main.service)] ; "*"pid=$(show MainPID cmd-main.service) ;"*) ;;
*) fail "not the main process: $line" ;;
esac

systemctl start cmd-hooks.socket
same "of a socket" "$(lines ExecStartPre cmd-hooks.socket)" "$(of true true no "$ran")"
systemctl stop cmd-hooks.socket
same "of a socket, stopped" "$(lines ExecStopPost cmd-hooks.socket)" "$(of false false yes "$one")"
same "of a socket on the bus" "$(property ExecStopPost cmd-hooks.socket Socket)" \
    'a(sasbttttuii) 1 "false" 1 "false" true T T T T P 1 1'

# All of them are among the properties that are shown without being named.
same "without being named" \
    "$(systemctl show cmd-main.service | grep '^Exec[A-Za-z]*={' | cut -d= -f1 | sort)" \
    "ExecStart
ExecStartEx
ExecStartPre
ExecStartPreEx"
