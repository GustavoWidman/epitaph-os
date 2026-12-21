# Run scripts in Bash and as programs, each in a network namespace of its
# own, and compare what they print, how they end and the rules they leave.
# The argument selects the scripts: `random`, `firewall` or `other`.
set -u
export LC_ALL=C PATH=$PATH:/run/current-system/sw/bin
cases=${CASES:-/etc/iptables-scripts}
case $1 in
random | firewall | other)
    result=$(mktemp -d)
    trap 'rm -r "$result"' EXIT
    export result
    # An emulated machine has the time for some of the random scripts only.
    read -r now _ </proc/uptime
    [ "$1" != random ] || export last_start=$((${now%.*} + 15))
    # The kernel loads the modules of iptables once for all of them.
    if [ "$1" = other ]; then
        ls "$cases/scripts" | grep -v "^random-\|^firewall-"
    else
        ls "$cases/scripts" | grep "^$1-"
    fi | xargs -P "$(nproc)" -n 1 /bin/sh "$0"
    status=$?
    sort "$result"/*.summary | uniq -c
    [ "$1" = other ] || exit $status
    # One process for each command would take more than 40.
    systemctl restart iptables-batch || exit 1
    read -r processes rules </run/iptables-batch
    if [ "$rules" != 40 ] || [ "$processes" -ge 40 ]; then
        echo "iptables-batch: $rules rules with $processes processes"
        exit 1
    fi
    exit $status
    ;;
esac

read -r now _ </proc/uptime
if [ "${now%.*}" -gt "${last_start:-${now%.*}}" ]; then
    echo "no time" >"$result/$1.summary"
    exit
fi

case=$1
name=${case##*/}
dir=$cases/scripts/$name
work=$result/$name
shell=$(readlink -f /run/current-system/sw/bin/bash)
mkdir "$work"
cd "$work" || exit 255

# Both kinds of processes start with this and nothing else.
prepare='
    PATH=$1
    for family in 4 6; do
        [ $family = 4 ] && address=10.0.0.0/8 || address=2001:db8::/32
        ipset create hosts$family hash:net family inet$([ $family = 4 ] || echo 6)
        ipset add hosts$family $address
    done
'
read -r path <"$cases/path"
run() {
    env -i PATH="$PATH" kind="$1" dir="$dir" shell="$shell" unshare --net --pid --fork "$shell" -c "$prepare"'
        PATH=/run/current-system/sw/bin
        for script in "$dir"/*.sh; do
            before=$("$shell" -c "echo \$\$")
            if [ $kind = bash ]; then
                env -i PATH="$1" "$shell" -e "$script"
            else
                env -i PATH="$1" /usr/lib/epitaph/init --epitaph-service-program 3 default 3<"${script%.sh}.json"
            fi >>$kind.output 2>&1 </dev/null
            echo "$script $?" >>$kind.status
            echo $(($("$shell" -c "echo \$\$") - before)) >>$kind.processes
            {
                iptables-save
                ip6tables-save
                nft list ruleset
            } 2>&1 | grep -v "^#" >>$kind.rules
        done
    ' _ "$path"
}
fail() {
    echo "$name: $*"
    exit 1
}

run bash
run program
for part in status output rules; do
    diff -u bash.$part program.$part || fail "different $part"
done

# A batch needs few processes. One that the kernel refuses comes on top.
read -r bash <bash.processes
read -r program <program.processes
if [ "$program" -lt "$bash" ]; then
    outcome=applied
elif [ "$program" -gt "$bash" ]; then
    outcome=refused
else
    outcome=none
fi
read -r expected <"$dir/expected"
[ "$expected" = any ] || [ "$expected" = $outcome ] || fail "$outcome batch instead of $expected"
echo $outcome >"$result/$name.summary"

# Compare each command with what the compiler expects of it.
[ -s "$dir/commands" ] || exit 0
env shell="$shell" dir="$dir" unshare --net "$shell" -c "$prepare"'
    while read -r expected && read -r command <&3; do
        "$shell" -c "$command" >/dev/null 2>&1
        status=$?
        case $expected in
            !) [ $status != 0 ] ;;
            "0?") [ $status = 0 ] || break ;;
            *) [ $status = $expected ] ;;
        esac || { echo "$command: status $status instead of $expected"; exit 1; }
    done 3<"$dir/commands" <"$dir/statuses"
' _ "$path" 2>&1 || fail "unexpected status"
