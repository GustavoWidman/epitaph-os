#!/bin/sh
# Run from the Linux initrd before the first mount, even a read-only
# mount. Journal replay would hide an incomplete orderly shutdown.
set -eu
export LC_ALL=C
header=$(dumpe2fs -h "$1")
printf '%s\n' "$header"
code=0
e2fsck -fn "$1" || code=$?
echo "FSCK_BEFORE_REPLAY $code"
test "$code" = 0
clean=no
while read -r field key value; do
    case "$field $key" in
        "Filesystem state:") clean=$value ;;
        "Filesystem features:")
            case " $value " in *" needs_recovery "*) exit 1 ;; esac ;;
    esac
done <<EOF
$header
EOF
test "$clean" = clean
echo "beside-test clean"
