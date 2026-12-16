#!/bin/sh
set -eu
for program in c rust atomic float std; do
    /bin/"$program-$(uname -m)" 123456789012345 >/tmp/native
    for arch in aarch64 x86_64; do
        echo "$program $arch"
        /bin/translator "/bin/$program-$arch" 123456789012345 >/tmp/translated
        cmp /tmp/native /tmp/translated
    done
done
