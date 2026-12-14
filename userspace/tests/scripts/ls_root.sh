out=$(ls /) || { echo "ls / failed" >&2; exit 1; }
for dir in bin etc; do
    echo "$out" | grep -qx "$dir" || { echo "ls / does not list $dir:" $out >&2; exit 1; }
done
