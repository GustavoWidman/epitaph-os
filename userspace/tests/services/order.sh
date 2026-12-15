# Units start as they are ordered, and those that are not at the same time.
. /usr/lib/epitaph/lib

systemctl start order.target || fail "order.target did not start"
same "units that ran" "$(wc -l < /run/order)" 4
same "the first" "$(head -n 1 /run/order)" first
# Each of the pair waits for the other.
same "the last" "$(tail -n 1 /run/order)" last
property order-left Result success
