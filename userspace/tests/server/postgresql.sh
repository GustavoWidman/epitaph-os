# PostgreSQL keeps tables for a user it knows by the name of their login, and
# serves several at once.
PATH=$PATH:/run/current-system/sw/bin
sql() {
    runuser -u postgres -- psql -v ON_ERROR_STOP=1 -qAt -d app "$@"
}
said=$(sql -c 'create table numbers as select i, md5(i::text) as hash from generate_series(1, 100000) i' \
    -c 'create index on numbers (hash)' \
    -c 'set max_parallel_workers_per_gather = 2' \
    -c 'set min_parallel_table_scan_size = 0' \
    -c 'select count(*), sum(i) from numbers' \
    -c "select i from numbers where hash = md5('4242')")
echo "$said"
[ "$said" = "100000|5000050000
4242" ] || exit 1

# The bench of PostgreSQL: each transaction waits for the disk once.
runuser -u postgres -- pgbench -q -i -s 2 app || exit 1
runuser -u postgres -- pgbench -c 8 -j 4 -T 3 app > /tmp/pgbench 2>&1 || { cat /tmp/pgbench; exit 1; }
cat /tmp/pgbench
tps=$(sed -n 's/^tps = \([0-9.]*\).*/\1/p' /tmp/pgbench)
echo "bench server_postgresql $tps transactions/s" > /dev/console
