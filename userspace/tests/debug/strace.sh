# strace shows the system calls of a pipeline, counts them, makes one fail,
# and attaches to a program that runs.
. /libexec/debug/setup.sh

# A file for each process, in which no call of another cuts one in two.
strace -ff -o $dir/calls bash -c 'echo hello | tr a-z A-Z | cat' > $dir/output ||
    fail "strace -ff: $(cat $dir/calls.*)"
[ "$(ls $dir/calls.* | wc -l)" = 4 ] || fail "not 4 processes: $(ls $dir)"
cat $dir/calls.* > $dir/log
[ "$(cat $dir/output)" = HELLO ] || fail "the pipeline wrote $(cat $dir/output)"
has $dir/log \
    'execve\(".*/bash", \["bash", "-c", "echo hello \| tr a-z A-Z \| cat"\], 0x[0-9a-f]+ /\* [0-9]+ vars \*/\) = 0' \
    'clone\(child_stack=NULL, flags=CLONE_CHILD_CLEARTID\|CLONE_CHILD_SETTID\|SIGCHLD, child_tidptr=0x[0-9a-f]+\) = [0-9]+' \
    'openat\(AT_FDCWD, ".*/libc\.so\.6", O_RDONLY\|O_CLOEXEC\) = 3' \
    'mmap\(0x[0-9a-f]+, [0-9]+, PROT_READ\|PROT_[A-Z]+, MAP_PRIVATE\|MAP_FIXED\|MAP_DENYWRITE, 3, 0(x[0-9a-f]+)?\) = 0x[0-9a-f]+' \
    'write\(1, "hello\\n", 6\) += 6' \
    'read\(0, "hello\\n", [0-9]+\) += 6' \
    'write\(1, "HELLO\\n", 6\) += 6' \
    'wait4\(-1, \[\{WIFEXITED\(s\) && WEXITSTATUS\(s\) == 0\}\], 0, NULL\) = [0-9]+' \
    '\-\-\- SIGCHLD \{si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=[0-9]+, si_uid=0, si_status=0, ' \
    'exit_group\(0\) += \?' \
    '\+\+\+ exited with 0 \+\+\+'

strace -c -f -o $dir/log bash -c 'for n in 1 2 3; do (exit $n); done' || [ $? = 3 ] ||
    fail "strace -c: $(cat $dir/log)"
has $dir/log '^% time +seconds +usecs/call +calls +errors syscall' \
    '^ *[0-9.]+ +[0-9.]+ +[0-9]+ +3 +clone$' '^100\.00 .* total$'

strace --seccomp-bpf -f -e trace=openat,getppid -o $dir/log \
    python3 -S -c 'import os; os.getppid(); os.getpid()' || fail "strace --seccomp-bpf: $(cat $dir/log)"
has $dir/log 'openat\(AT_FDCWD, ".*/libc\.so\.6"' 'getppid\(\) += [0-9]+'
! grep -vE 'openat\(|getppid\(|\+\+\+ exited with 0' $dir/log || fail "other calls were shown"

touch $dir/a $dir/b
! strace -e trace=unlinkat -e inject=unlinkat:error=EROFS:when=2 -o $dir/log \
    rm $dir/a $dir/b 2> $dir/output || fail "rm did not fail"
has $dir/output "cannot remove '$dir/b': Read-only file system"
has $dir/log 'unlinkat\(AT_FDCWD, ".*/b", 0\) = -1 EROFS \(Read-only file system\) \(INJECTED\)'
[ ! -e $dir/a ] && [ -e $dir/b ] || fail "a and b: $(ls $dir)"
strace -e inject=getpid:retval=7 -o $dir/log \
    python3 -S -c 'import os; raise SystemExit(os.getpid())' || [ $? = 7 ] || fail "not 7: $(tail $dir/log)"
strace -e inject=getppid:signal=USR1 -o $dir/log python3 -S -c 'import os, signal
signal.signal(signal.SIGUSR1, lambda *_: os._exit(9))
os.getppid()' || [ $? = 9 ] || fail "no signal: $(tail $dir/log)"

$TARGET wait > $dir/output &
target=$!
until [ "$(cut -d' ' -f3 /proc/$target/stat)" = S ]; do sleep 0.01; done
strace -f -p $target -o $dir/log &
strace=$!
until [ "$(grep -c nanosleep $dir/log)" -ge 20 ]; do sleep 0.01; done
kill -INT $strace
wait $strace || true
has $dir/log 'clock_nanosleep\(CLOCK_[A-Z]+, 0, \{tv_sec=0, tv_nsec=10000000\}'
[ "$(grep nanosleep $dir/log | cut -d' ' -f1 | sort -u | wc -l)" = 3 ] ||
    fail "not 3 threads: $(cat $dir/log)"
grep -q '^TracerPid:	0' /proc/$target/status || fail "still traced"
kill $target
wait $target || [ $? = 143 ] || fail "the program ended with $?"
