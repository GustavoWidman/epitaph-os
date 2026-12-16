# systemd-coredump keeps the core of a program that crashed, and says where in
# its code that was.
PATH=$PATH:/run/current-system/sw/bin
sh -c 'ulimit -c unlimited; exec sleep 60' &
crashed=$!
sleep 0.1
kill -SEGV $crashed
wait $crashed
for _ in $(seq 50); do
    said=$(coredumpctl info $crashed --no-pager 2>&1) && break
    sleep 0.1
done
echo "$said"
echo "$said" | grep -q 'Signal: 11 (SEGV)' || exit 1
echo "$said" | grep -q 'Storage: .*(present)' || exit 1
echo "$said" | grep -q 'Stack trace of thread' || exit 1
coredumpctl dump $crashed --no-pager --output=/tmp/core > /dev/null 2>&1 || exit 1
[ "$(od -An -c -N4 /tmp/core | tr -d ' ')" = '177ELF' ]
