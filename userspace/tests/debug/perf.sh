# perf counts what a program does, samples it with its calls, and names the
# functions that it spent its time in.
. /libexec/debug/setup.sh

# It finds the kinds of events in /sys.
mountpoint -q /sys || mount -t sysfs none /sys

# Its own directory for what it knows of files, and no pager.
export HOME=$dir PERF_PAGER=cat
busy='import time
end = time.time() + 1
while time.time() < end: sum(i * i for i in range(1000))'

perf stat -x, -o $dir/stat -e task-clock,page-faults,context-switches,cpu-migrations \
    python3 -S -c "$busy" || fail "perf stat: $(cat $dir/stat)"
# The value, its unit, the event, and how long and how much of that it counted.
has $dir/stat '^[0-9.]+,msec,task-clock,[0-9]+,100\.00,' \
    '^[1-9][0-9]*,,page-faults,[0-9]+,100\.00,' \
    '^[0-9]+,,context-switches,[0-9]+,100\.00,' \
    '^[0-9]+,,cpu-migrations,[0-9]+,100\.00,'

# Without a counter of the processor it takes a clock by itself.
perf record -F 500 -o $dir/data python3 -S -c "$busy" > $dir/log 2>&1 ||
    fail "perf record: $(cat $dir/log)"
perf report -i $dir/data --stdio --sort comm,dso,symbol > $dir/report 2> $dir/log ||
    fail "perf report: $(cat $dir/log)"
has $dir/report ' [0-9.]+% +python3 +libpython3[0-9.]*\.so[0-9.]* +\[\.\] _PyEval_EvalFrameDefault'
perf script -i $dir/data -F comm,pid,event,ip,sym > $dir/script 2> $dir/log ||
    fail "perf script: $(cat $dir/log)"
samples=$(grep -c '^ *python3 ' $dir/script)
# 500, unless the machine has little of a CPU for it.
[ $samples -ge 20 ] || fail "$samples samples in a second: $(head $dir/script)"

# The calls, by the copies of the stack that the samples have.
perf record -e cpu-clock:u -F 200 --call-graph dwarf,8192 -o $dir/data \
    python3 -S -c "$busy" > $dir/log 2>&1 || fail "perf record --call-graph: $(cat $dir/log)"
perf script -i $dir/data -F comm,ip,sym > $dir/script 2> $dir/log ||
    fail "perf script: $(cat $dir/log)"
has $dir/script '^[[:space:]]+[0-9a-f]+ Py_BytesMain' '^[[:space:]]+[0-9a-f]+ _start'

# A program that runs already. The end of that is the end of the record.
python3 -S -c 'while True: pass' &
endless=$!
mkfifo $dir/control $dir/answer
exec 8<> $dir/control 9<> $dir/answer
perf record -D -1 --control fifo:$dir/control,$dir/answer -e task-clock -p $endless \
    -o $dir/running > $dir/log 2>&1 &
record=$!
# It answers once it has read what the program maps, for which it has to run.
echo enable >&8
read -r -t 60 _ <&9 || fail "perf record -p does not start: $(cat $dir/log)"
sleep 0.3
kill $endless
wait $record || fail "perf record -p: $(cat $dir/log)"

perf record -e cpu-clock -a -o $dir/data sleep 0.3 > $dir/log 2>&1 ||
    fail "perf record -a: $(cat $dir/log)"
perf script -i $dir/data -F comm,cpu,ip > $dir/script 2> $dir/log || fail "perf script: $(cat $dir/log)"
[ -s $dir/script ] || fail "no sample of a whole CPU: $(cat $dir/log)"
