# A reader of the journal's text that has seen enough closes the pipe, as
# `grep -q` does. That ends journalctl, unless SIGPIPE is ignored as it is in
# a service. Then it succeeds, which `set -o pipefail` in a script goes by.
set -u
export PATH=/run/current-system/sw/bin:$PATH
status=$(mktemp)
ends_with() { # STATUS OPTION
    { sleep 0.2; env "$2" journalctl -b -o json; echo $? > "$status"; } | true
    [ "$(cat "$status")" = "$1" ] || { echo "$2: status $(cat "$status"), want $1"; exit 1; }
}
[ "$(journalctl -b -o json | wc -c)" -gt 65536 ] || { echo "the journal fits into a pipe"; exit 1; }
ends_with 0 --ignore-signal=PIPE
ends_with 141 --default-signal=PIPE
