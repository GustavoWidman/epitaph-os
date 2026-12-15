# GNU hello as nixpkgs builds it, from its source with the stdenv's compiler:
# unpacked, configured, compiled, tested and installed by some ten thousand
# processes. Every byte is what the binary cache has.
. /libexec/store/setup.sh
. /libexec/store/package
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT

start=$(date +%s%N)
out=$(nix-store --realise $DERIVATION 2> $dir/log) || fail "$(tail -n 40 $dir/log)"
echo "bench hello_build $(( ($(date +%s%N) - start) / 1000000 )) ms" > /dev/console
[ "$out" = "$OUTPUT" ] || fail "built $out, not $OUTPUT"
[ "$($out/bin/hello)" = "Hello, world!" ] || fail "it says $($out/bin/hello)"
hash=$(nix-store --query --hash $out)
[ "$hash" = "$HASH" ] || fail "it hashes to $hash, the binary cache's to $HASH"
