# A bash script with a function, a heredoc, a pipeline through coreutils,
# command substitution and arrays.
PATH=/nix/profile/bin:/bin
cat > /tmp/script.bash <<'SCRIPT'
set -euo pipefail
count() {
    sort | uniq -c | while read -r n word; do echo "$word=$n"; done
}
words=(pear apple pear fig apple pear)
counts=$(printf '%s\n' "${words[@]}" | count | tr '\n' ' ')
echo "counts: $counts"
cat <<END
items: ${#words[@]} last: ${words[-1]} upper: ${words[3]^^}
END
declare -A seen=()
for w in "${words[@]}"; do seen[$w]=1; done
echo "distinct: ${#seen[@]}"
SCRIPT
out=$(bash /tmp/script.bash 2>&1)
rm -f /tmp/script.bash
[ "$out" = "counts: apple=2 fig=1 pear=3 
items: 6 last: pear upper: FIG
distinct: 3" ] || { echo "the script printed '$out'" >&2; exit 1; }
