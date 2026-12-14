out=$(sh -c 'exit 3'; echo $?)
[ "$out" = 3 ] || { echo "sh -c 'exit 3'; echo \$? gave '$out'" >&2; exit 1; }
