# gdb runs a program: breakpoints in two threads, steps, a call, and a
# watchpoint that the debug registers hold.
. /libexec/debug/setup.sh
cat > $dir/commands <<'GDB'
tbreak waiter
break inner
run
continue
backtrace
info threads
print number
step
finish
print triple(14)
delete
watch COUNTER
continue
GDB
# A CPU that QEMU emulates never comes back from an access to a watched word,
# whatever the kernel.
! grep -qw emulated /proc/cmdline || sed -i '/^watch/,$d' $dir/commands
cat >> $dir/commands <<'GDB'
delete
continue
GDB
debug -x $dir/commands $TARGET > $dir/log || fail "gdb: $(cat $dir/log)"
has $dir/log \
    'Thread [23] "target" hit Temporary breakpoint 1, target::waiter \(_?number=[01]\)' \
    'Thread 1 "target" hit Breakpoint 2, target::inner \(number=0\)' \
    '^#0  target::inner \(number=0\) at .*target\.rs:[0-9]+' \
    '^#1  0x[0-9a-f]+ in target::outer \(number=4\)' \
    '^#2  0x[0-9a-f]+ in target::main \(\)' \
    '^\* 1    LWP [0-9]+ "target"' \
    '^  3    LWP [0-9]+ "target"' \
    '^\$1 = 0' \
    '^target::triple \(number=0\)' \
    '^Value returned is \$2 = 0' \
    '^\$3 = 42' \
    '^sum 22 counter 18' \
    'exited normally\]'
# The values look as the language of the code that changed them has them,
# which is C's if the processor's atomics are called.
if grep -q '^watch' $dir/commands; then
    has $dir/log 'hit Hardware watchpoint [0-9]+: COUNTER' \
        '^Old value = .*value( =|:) 0' '^New value = .*value( =|:) 3'
fi
