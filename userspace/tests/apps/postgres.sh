# PostgreSQL makes a cluster, serves several clients at once, and has what
# they committed after it was killed.
. /libexec/apps/setup.sh
dir=/var/lib/postgres
mkdir -p $dir && chown user $dir
# A link to the program in another directory would send it looking for its
# files there.
PATH=$(dirname $(readlink /nix/profile/bin/postgres)):$PATH
as_user() { su user -s /bin/sh -c "PATH=$PATH PGHOST=$dir PGUSER=user PGDATABASE=postgres $*"; }
control() { as_user "pg_ctl -D $dir/data -l $dir/log -w $*"; }
query() { as_user "psql -v ON_ERROR_STOP=1 -Atc '$1'"; }
trap 'tail -n 20 $dir/log' EXIT
bench initdb as_user "initdb -D $dir/data --no-locale -E UTF8 -A trust > /tmp/initdb" || fail "$(cat /tmp/initdb)"
control start -o "'-k $dir -c listen_addresses=127.0.0.1'"
as_user "pgbench -iq" 2>&1 | tail -n 1
as_user "pgbench -c 8 -j 2 -t 200" > /tmp/pgbench || fail "$(cat /tmp/pgbench)"
grep tps /tmp/pgbench > /dev/console
committed="select count(*), sum(delta) from pgbench_history"
before=$(query "$committed")
[ "${before%%|*}" = 1600 ] || fail "$before"
kill -KILL $(head -n 1 $dir/data/postmaster.pid)
# It does not start while children of the last one are there, which end once
# they see that it is gone.
until_ control start -o "'-k $dir'"
after=$(query "$committed")
[ "$before" = "$after" ] || fail "$before before, $after after"
control stop
trap - EXIT
