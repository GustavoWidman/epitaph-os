# GNU coreutils from nixpkgs: listing, reading, hashing, the clock, stat and
# file operations in /tmp.
PATH=/nix/profile/bin:/bin
fail() { echo "$*" >&2; exit 1; }
listing=$(ls -la /nix/store | head -n 3)
case "$listing" in
total*) ;;
*) fail "ls -la /nix/store | head printed '$listing'" ;;
esac
ls -la /nix/store | grep -q -- '-glibc-' || fail "ls -la /nix/store lists no glibc"
printf 'one two\nthree\n' > /tmp/words
[ "$(cat /tmp/words)" = "one two
three" ] || fail "cat read '$(cat /tmp/words)'"
counts="$(wc -l < /tmp/words) $(wc -w < /tmp/words) $(wc -c < /tmp/words)"
[ "$counts" = "2 3 14" ] || fail "wc counted '$counts' lines, words and bytes"
sum=$(printf abc | sha256sum)
[ "$sum" = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -" ] \
    || fail "sha256sum of abc is '$sum'"
touch /tmp/now
now=$(date +%s)
mtime=$(stat -c %Y /tmp/now)
[ $((now - mtime)) -ge 0 ] && [ $((now - mtime)) -le 2 ] \
    || fail "date +%s is $now, a file just written has mtime $mtime"
[ "$(stat -c '%s %F %a' /tmp/words)" = "14 regular file 644" ] \
    || fail "stat of /tmp/words says '$(stat -c '%s %F %a' /tmp/words)'"
cp /tmp/words /tmp/copy && mv /tmp/copy /tmp/moved || fail "cp or mv failed"
cmp -s /tmp/words /tmp/moved || fail "the moved copy differs"
rm /tmp/moved /tmp/words /tmp/now
[ ! -e /tmp/moved ] || fail "rm left /tmp/moved"
dir=$(mktemp -d)
file=$(mktemp -p "$dir")
[ -d "$dir" ] && [ -f "$file" ] || fail "mktemp made '$dir' and '$file'"
rm -r "$dir"
case "$(readlink /proc/self/exe)" in
/nix/store/*-coreutils-*/bin/coreutils) ;;
*) fail "readlink /proc/self/exe is '$(readlink /proc/self/exe)'" ;;
esac
