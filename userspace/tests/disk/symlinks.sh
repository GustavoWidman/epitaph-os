# Links resolve on ext4: a chain of ten, a relative link, and links whose
# targets are too long for the inode (100 bytes, kept as inline data, and
# 300 bytes, kept in a block). readlink gives each target as written.
links=/fixtures/links
fail() { echo "$*" >&2; exit 1; }

# A target of $1 bytes that names ../files/small, as xtask writes it.
padded() {
    target=../files/small
    pad=$(( ($1 - ${#target}) / 2 ))
    while [ "$pad" -gt 0 ]; do
        target=./$target
        pad=$((pad - 1))
    done
    echo "$target"
}

for link in hop-0 hop-9 relative medium slow; do
    got=$(cat "$links/$link") || fail "cannot read through $link"
    [ "$got" = "hello, ext4" ] || fail "reading through $link gives $got"
done
[ "$(readlink "$links/hop-0")" = /fixtures/files/small ] || fail "hop-0 points to $(readlink "$links/hop-0")"
[ "$(readlink "$links/hop-9")" = hop-8 ] || fail "hop-9 points to $(readlink "$links/hop-9")"
[ "$(readlink "$links/relative")" = ../files/small ] || fail "relative points to $(readlink "$links/relative")"
[ "$(readlink -f "$links/hop-9")" = /fixtures/files/small ] || fail "hop-9 resolves to $(readlink -f "$links/hop-9")"
for spec in medium:100 slow:300; do
    link=${spec%:*} length=${spec#*:}
    got=$(readlink "$links/$link")
    [ "$got" = "$(padded "$length")" ] || fail "$link points to $got"
    [ "$(stat -c %s "$links/$link")" -eq "$length" ] || fail "$link has size $(stat -c %s "$links/$link")"
done
