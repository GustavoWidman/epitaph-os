cd /tmp || { echo "cd /tmp failed" >&2; exit 1; }
[ "$(pwd)" = /tmp ] || { echo "pwd after cd /tmp is '$(pwd)'" >&2; exit 1; }
