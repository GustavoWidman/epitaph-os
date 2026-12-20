# The three pressure protocols are independent. The payloads include a NUL.
. /usr/lib/epitaph/lib

group=/sys/fs/cgroup/system.slice/try.service
default=c29tZSAyMDAwMDAgMjAwMDAwMAA=
show='echo "${MEMORY_PRESSURE_WATCH-none} ${MEMORY_PRESSURE_WRITE-none} ${CPU_PRESSURE_WATCH-none} ${CPU_PRESSURE_WRITE-none} ${IO_PRESSURE_WATCH-none} ${IO_PRESSURE_WRITE-none}"'
same "defaults" "$(as_service '' "$show")" "$group/memory.pressure $default none none none none"
same "skip" "$(as_service 'MemoryPressureWatch=skip
CPUPressureWatch=skip
IOPressureWatch=skip
CPUWeight=200' "$show")" "none none none none none none"
same "off" "$(as_service 'MemoryPressureWatch=off
CPUPressureWatch=no
IOPressureWatch=false' "$show")" "/dev/null none /dev/null none /dev/null none"
same "auto" "$(as_service 'MemoryAccounting=no
MemoryPressureWatch=auto
CPUQuota=25%
CPUPressureWatch=auto
IOPressureWatch=auto' "$show")" "none none $group/cpu.pressure $default none none"
same "automatic IO" "$(as_service 'MemoryPressureWatch=skip
IOAccounting=yes
IOPressureWatch=auto' "$show")" "none none none none $group/io.pressure $default"
same "thresholds" "$(as_service 'MemoryPressureWatch=on
MemoryPressureThresholdSec=75ms
CPUPressureWatch=true
CPUPressureThresholdSec=0
IOPressureWatch=yes
IOPressureThresholdSec=3s' "$show")" "$group/memory.pressure c29tZSA3NTAwMCAyMDAwMDAwAA== $group/cpu.pressure c29tZSAxIDIwMDAwMDAA $group/io.pressure c29tZSAyMDAwMDAwIDIwMDAwMDAA"

# A private namespace sees the unit at its root. nsdelegate allows
# opening the PSI file read-write but denies trigger writes at that root.
same "private cgroup" "$(as_service 'User=user
ProtectControlGroups=strict
IOPressureWatch=on' 'echo "$IO_PRESSURE_WATCH"; probe io-pressure')" "/sys/fs/cgroup/io.pressure EPERM"

# Without a new cgroup namespace the user can program all three triggers
# even when the rest of the hierarchy is read-only.
same "memory and IO pressure" "$(as_service 'User=user
ProtectControlGroups=yes
IOPressureWatch=on' 'probe memory-pressure io-pressure')" "ok ok"
same "CPU pressure" "$(as_service 'User=user
ProtectControlGroups=yes
CPUAffinity=0
CPUPressureWatch=on
CPUPressureThresholdSec=1ms' 'probe pressure')" ok
