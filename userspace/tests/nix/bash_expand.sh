# bash from nixpkgs, loaded by glibc's ld-linux: arithmetic expansion and a
# [[ ]] glob match.
PATH=/nix/profile/bin:/bin
out=$(bash -c 'echo $((6*7)); [[ abc == a* ]] && echo glob-ok' 2>&1)
[ "$out" = "42
glob-ok" ] || { echo "bash printed '$out'" >&2; exit 1; }
