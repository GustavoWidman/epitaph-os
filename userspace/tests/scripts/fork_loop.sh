out=$(for i in $(seq 1 200); do /bin/true || { echo "round $i failed"; break; }; done; echo loop-ok)
[ "$out" = loop-ok ] || { echo "200 rounds of /bin/true gave:" $out >&2; exit 1; }
