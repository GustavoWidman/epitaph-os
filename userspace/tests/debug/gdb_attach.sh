# gdb attaches to a Python program whose threads sleep in the C library, looks
# at each through the shared libraries it runs in, and lets it go on.
. /libexec/debug/setup.sh
cat > $dir/program.py <<'PYTHON'
import sys, threading, time

def wait(stop):
    while not stop.is_set():
        time.sleep(0.02)

stop = threading.Event()
threads = [threading.Thread(target=wait, args=(stop,)) for _ in range(3)]
for thread in threads:
    thread.start()
print("up", flush=True)
sys.stdin.readline()
stop.set()
for thread in threads:
    thread.join()
print("done", flush=True)
PYTHON
mkfifo $dir/input
python3 $dir/program.py < $dir/input > $dir/output &
python=$!
exec 3> $dir/input
until grep -q up $dir/output; do sleep 0.01; done

debug -p $python -ex "info threads" -ex "thread apply all backtrace" \
    -ex "info sharedlibrary" -ex "print (int) getpid()" -ex detach > $dir/log ||
    fail "gdb: $(cat $dir/log)"
has $dir/log \
    "^\* 1 +Thread 0x[0-9a-f]+ \(LWP $python\) \"python3" \
    '^  4 +Thread 0x[0-9a-f]+ \(LWP [0-9]+\)' \
    '^#[0-9]+ +0x[0-9a-f]+ in (__GI___)?clock_nanosleep.* from .*/libc\.so\.6' \
    '^#[0-9]+ +0x[0-9a-f]+ in _PyEval_EvalFrameDefault \(\) from .*/libpython3.*\.so' \
    '^#[0-9]+ +0x[0-9a-f]+ in _start \(\)' \
    "^\\\$1 = $python" \
    'detached\]'
[ "$(grep -c _PyEval_EvalFrameDefault $dir/log)" -ge 4 ] ||
    fail "not every thread runs Python: $(cat $dir/log)"
grep -q '^TracerPid:	0' /proc/$python/status || fail "still traced"
echo >&3
wait $python || fail "the program ended with $?"
grep -q done $dir/output || fail "the program did not go on"
