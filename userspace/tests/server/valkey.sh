# Valkey rewrites its append-only file in a child. Both the snapshot and
# the changes after it must survive a restart.
PATH=$PATH:/run/current-system/sw/bin
set -e
cache() { valkey-cli -e -s /run/redis-cache/redis.sock "$@"; }
[ "$(cache set visits 41)" = OK ]
[ "$(cache set temporary remove)" = OK ]
cache bgrewriteaof
for _ in $(seq 100); do
    info=$(cache info persistence | tr -d '\r')
    echo "$info" | grep -qx 'aof_rewrite_in_progress:0' && break
    sleep 0.1
done
echo "$info" | grep -qx 'aof_rewrite_in_progress:0'
echo "$info" | grep -qx 'aof_last_bgrewrite_status:ok'
[ "$(cache incr visits)" = 42 ]
[ "$(cache del temporary)" = 1 ]
systemctl restart redis-cache
[ "$(cache get visits)" = 42 ]
[ "$(cache exists temporary)" = 0 ]
