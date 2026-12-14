out=$(echo hello | cat)
[ "$out" = hello ] || { echo "echo hello | cat gave '$out'" >&2; exit 1; }

out=$(echo hello | cat | cat)
[ "$out" = hello ] || { echo "echo hello | cat | cat gave '$out'" >&2; exit 1; }
