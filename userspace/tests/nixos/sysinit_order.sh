# No service with default dependencies starts before sysinit.target is up, so
# all of them find what a unit that is ordered before it leaves behind.
set -eu
export LC_ALL=C SYSTEMD_PAGER= SYSTEMD_COLORS=0
export PATH=/run/current-system/sw/bin:$PATH
up=$(systemctl show -P ActiveEnterTimestampMonotonic sysinit.target)
[ "$up" -gt 0 ] || { echo "sysinit.target is not up"; exit 1; }
systemctl show '*.service' -p Id,DefaultDependencies,InactiveExitTimestampMonotonic |
    awk -F= -v up="$up" '
        function check() {
            if (defaults == "yes" && start > 0) {
                seen++
                if (start < up) { print id " started " up - start " us before sysinit.target"; early++ }
            }
            id = defaults = ""; start = 0
        }
        $0 == "" { check() }
        $1 == "Id" { id = $2 }
        $1 == "DefaultDependencies" { defaults = $2 }
        $1 == "InactiveExitTimestampMonotonic" { start = $2 }
        END { check(); print early + 0 " of " seen + 0 " services started before sysinit.target"; exit early > 0 || seen < 5 }'
