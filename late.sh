#!/bin/bash
# late.sh ARCH JOBS: the tests of several CPUs again and again.
mkdir -p build/test-logs
nproc; grep -m1 "model name" /proc/cpuinfo; ls -l /dev/kvm
# When this machine itself stood still, and what its host took from it.
python3 - > build/test-logs/host.txt <<'P' &
import time
last = time.monotonic(); told = 0
while True:
    time.sleep(0.01)
    now = time.monotonic()
    if now - last > 0.1:
        print(f"{time.time():.3f} stood {now - last:.3f}", flush=True)
    if now - told > 10:
        told = now
        print(f"{time.time():.3f}", open("/proc/stat").readline().strip(),
              open("/proc/pressure/cpu").readline().strip(), flush=True)
    last = now
P
host=$!
cargo xtask test ktest::smp ktest::console --arch "$1" --kernel epitaph --cpus 4 --for 18m --jobs "$2" 2>&1 | grep -av "^pass "
kill $host
mv build/*/soak build/test-logs/ 2>/dev/null
echo "== host"; grep stood build/test-logs/host.txt | sort -k3 -n | tail -n 20; tail -n 2 build/test-logs/host.txt
echo "== probe"; grep -rahE "Epitaph (probe|cpu|task)" build/test-logs/soak | cut -c1-600 | head -n 400
