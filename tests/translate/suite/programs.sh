#!/bin/sh
set -eu
for program in c rust atomic float std files; do
    /bin/"$program-$(uname -m)" 123456789012345 >/tmp/native
    for arch in aarch64 x86_64; do
        echo "$program $arch"
        /bin/translator "/bin/$program-$arch" 123456789012345 >/tmp/translated
        cmp /tmp/native /tmp/translated
    done
done
# The native reference has to run on Armv8.0 CPUs without LSE.
/bin/"atomic-$(uname -m)" >/tmp/native
/bin/translator /bin/lse-aarch64 >/tmp/translated
cmp /tmp/native /tmp/translated
