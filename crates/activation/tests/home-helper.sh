#!/bin/sh
# Stands in for setpriv in the tests of the Home Manager helpers. The plan,
# which is the last argument, says by its name how the helper behaves.
for plan; do :; done
name=${plan##*/}

# Shows for as long as the process runs that it does.
beat() {
    while :; do echo >> "$plan.beat"; done
}

case $name in
    endless) beat ;;
    mute) exec > /dev/null 2>&1; beat ;;
    loud) while :; do echo "a line that comes over and over"; done ;;
    loud-errors) while :; do echo "a line that comes over and over" >&2; done ;;
    behind) beat & ;;
    *) echo "work for $name" ;;
esac
