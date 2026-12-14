# /fixtures/sparse is 8 MiB of holes with three islands: 4096 bytes of H at
# 0, 10000 bytes of M at 3 MiB + 100, and 4096 bytes of T at its end. Holes
# read as zeros, islands as written, and the file takes far fewer blocks
# than its size.
file=/fixtures/sparse
fail() { echo "$*" >&2; exit 1; }

# Bytes other than $3 in the $2 bytes at $1, read $4 bytes at a time.
others() {
    dd if="$file" bs="$4" skip=$(($1 / $4)) count=$(($2 / $4)) 2>/dev/null | tr -d "$3" | wc -c
}
# Bytes read at all, likewise.
length() {
    dd if="$file" bs="$3" skip=$(($1 / $3)) count=$(($2 / $3)) 2>/dev/null | wc -c
}

mib=1048576
size=$(stat -c %s "$file")
[ "$size" -eq $((8 * mib)) ] || fail "size is $size"
blocks=$(stat -c %b "$file")
[ $((blocks * 512)) -lt $((size / 100)) ] || fail "$blocks blocks of 512 bytes for $size bytes"

for island in 0:4096:H:4096 $((3 * mib + 100)):10000:M:4 $((8 * mib - 4096)):4096:T:4096; do
    IFS=: read -r offset bytes byte unit <<EOT
$island
EOT
    [ "$(length "$offset" "$bytes" "$unit")" -eq "$bytes" ] || fail "short read of the $byte island"
    [ "$(others "$offset" "$bytes" "$byte" "$unit")" -eq 0 ] || fail "the $byte island holds other bytes"
done
for hole in 4096:$((3 * mib - 4096)):4096 $((3 * mib)):100:4 \
    $((3 * mib + 10100)):2188:4 $((3 * mib + 12288)):$((5 * mib - 16384)):4096; do
    IFS=: read -r offset bytes unit <<EOT
$hole
EOT
    [ "$(others "$offset" "$bytes" '\000' "$unit")" -eq 0 ] || fail "the hole at $offset is not zeros"
done
