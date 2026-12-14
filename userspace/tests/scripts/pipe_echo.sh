out=$(echo hello | cat)
[ "$out" = hello ] || { echo "echo hello | cat gave '$out'" >&2; exit 1; }

out=$(echo hello | cat | cat)
[ "$out" = hello ] || { echo "echo hello | cat | cat gave '$out'" >&2; exit 1; }

out=$(echo pipe-ok | cat)
[ "$out" = pipe-ok ] || { echo "echo pipe-ok | cat gave '$out'" >&2; exit 1; }

out=$(echo b a c | tr ' ' '\n' | sort | tr -d '\n')
[ "$out" = abc ] || { echo "echo b a c | tr | sort | tr gave '$out'" >&2; exit 1; }
