# /fixtures/dir is an indexed directory of 10,000 files, entry-0 to
# entry-9999, each holding its own name. A listing returns every name once,
# and a lookup finds the file of a name or nothing.
dir=/fixtures/dir
fail() { echo "$*" >&2; exit 1; }

# One listing serves every check, so the directory is read once.
listing=/tmp/big_dir.ls
ls -a "$dir" > "$listing" || fail "cannot list $dir"
count=$(grep -c '^entry-' "$listing")
[ "$count" -eq 10000 ] || fail "listed $count entries, not 10000"
[ "$(wc -l < "$listing")" -eq 10002 ] || fail "listed other entries than . and .. besides"
[ "$(head -n 2 "$listing" | tr '\n' ' ')" = ". .. " ] || fail "the listing does not start with . and .."
names=$(tail -n +3 "$listing")
listed=$(echo "$names" | sort | md5sum)
named=$(seq 0 9999 | sed 's/^/entry-/' | sort | md5sum)
[ "$listed" = "$named" ] || fail "the listing is not entry-0 to entry-9999 once each"
[ "$(echo "$names" | head -n 1)" = entry-0 ] || fail "ls does not start at entry-0"
[ "$(echo "$names" | tail -n 1)" = entry-9999 ] || fail "ls does not end at entry-9999"

for n in $(seq 0 97 9999) 9999; do
    got=$(cat "$dir/entry-$n") || fail "cannot read entry-$n"
    [ "$got" = "entry-$n" ] || fail "entry-$n holds $got"
done
for name in entry-10000 entry-01 entry- Entry-1 entry-1/; do
    [ ! -e "$dir/$name" ] || fail "$name exists"
done
