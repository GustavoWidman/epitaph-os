out=$(sleep 0.2 & wait $!; echo "status=$? bg-ok")
[ "$out" = "status=0 bg-ok" ] || { echo "sleep 0.2 & wait \$! gave '$out'" >&2; exit 1; }
