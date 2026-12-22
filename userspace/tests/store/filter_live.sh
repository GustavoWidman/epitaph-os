# nft: chains and counters that only the elements of a map with timeouts name.
. /libexec/store/setup.sh
mkdir -p /var/run
cd $(mktemp -d)
ip netns add live
trap 'ip netns delete live' EXIT
in="ip netns exec live"
ip -n live link set lo up

$in nft -f - <<'RULES'
table ip t {
	counter one { }
	chain target { }
	map jumps { type ipv4_addr : verdict; flags timeout; }
	map counts { type ipv4_addr : counter; flags timeout; }
}
RULES
before=$($in nft -s list ruleset)
# busy <what> <rules>: the batch has to fail for something in use.
busy() {
    ! echo "$2" | $in nft -f - 2> said || fail "$1 went away"
    grep -q "Device or resource busy" said || fail "$1: $(cat said)"
    is "the ruleset after $1" "$($in nft -s list ruleset)" "$before"
}
busy "a chain that a new element jumps to" "add element ip t jumps { 10.0.0.1 : jump target }
delete chain ip t target"
busy "a counter that a new element names" 'add element ip t counts { 10.0.0.1 : "one" }
delete counter ip t one'

$in nft add element ip t jumps '{ 10.0.0.1 : jump target }'
$in nft add element ip t counts '{ 10.0.0.1 : "one" }'
before=$($in nft -s list ruleset)
busy "a chain that an element jumps to" "delete chain ip t target"
busy "a counter that an element names" "delete counter ip t one"
$in nft -f - <<'RULES' || fail "what only deleted elements name is in use"
delete element ip t jumps { 10.0.0.1 : jump target }
delete chain ip t target
delete element ip t counts { 10.0.0.1 : "one" }
delete counter ip t one
RULES
case $($in nft list table ip t) in
*target* | *one*) fail "a deleted chain or counter stayed" ;;
esac
$in nft delete table ip t
