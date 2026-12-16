#!/bin/sh
set -eu
ulimit -c 0
for arch in x86_64 aarch64; do
    case $arch in
        x86_64) offset=1; bytes='0f, 0b' ;;
        aarch64) offset=4; bytes='00, 00, 00, 00' ;;
    esac
    status=0
    translator "/bin/fault-$arch" 2>/tmp/fault || status=$?
    test "$status" = 139
    grep "fault at 0x000000000040000$offset" /tmp/fault
    status=0
    translator "/bin/illegal-$arch" 2>/tmp/fault || status=$?
    test "$status" = 132
    grep -F "illegal instruction at 0x40000$offset: [$bytes" /tmp/fault
done
status=0
translator /bin/divide-x86_64 2>/tmp/fault || status=$?
test "$status" = 136
grep 'divide error at 0x400001' /tmp/fault
status=0
translator /bin/alignment-x86_64 2>/tmp/fault || status=$?
test "$status" = 139
grep 'fault at 0x0000000000400001' /tmp/fault
