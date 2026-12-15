# A service runs under the scheduling policy and on the processors its unit
# names.
. /usr/lib/epitaph/lib

try() {
    same "with $1" "$(as_service "$1" "exec /usr/lib/epitaph/probe scheduler reset cpus slack")" "$2"
}
cpus=$(/usr/lib/epitaph/probe cpus)
try "" "0 0 false $cpus 50000"
try CPUSchedulingPolicy=batch "3 0 false $cpus 50000"
try "CPUSchedulingPolicy=fifo
CPUSchedulingPriority=7" "1 7 false $cpus 0"
try "CPUSchedulingPolicy=rr
CPUSchedulingResetOnFork=yes" "2 1 true $cpus 0"
# Nothing a real-time thread waits for may be late, whatever its unit says.
try "CPUSchedulingPolicy=fifo
TimerSlackNSec=1ms" "1 1 false $cpus 0"
try CPUAffinity=0 "0 0 false 1 50000"
try TimerSlackNSec=1ms "0 0 false $cpus 1000000"
try "User=user
CPUSchedulingPolicy=idle
TimerSlackNSec=70us" "5 0 false $cpus 70000"
