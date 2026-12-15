# A binary cache: store paths packed into one on disk, then fetched from it
# over HTTP into another store, which checks their hashes.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'kill $server 2>/dev/null || true; chmod -R u+w $dir; rm -rf $dir' EXIT
server=

cat > $dir/build.nix <<'NIX'
let run = import /libexec/store/run.nix;
in run "parcel" ''
  mkdir -p $out/bin $out/empty
  head -c 2000000 /dev/zero > $out/zeros
  seq 100000 > $out/numbers
  echo 'echo delivered' > $out/bin/run
  chmod +x $out/bin/run
  ln -s bin/run $out/link
''
NIX
path=$(nix-build --no-out-link $dir/build.nix 2> $dir/log) || fail "$(cat $dir/log)"
nix copy --to "file://$dir/cache?compression=zstd" $path
[ -f $dir/cache/nix-cache-info ] || fail "no cache at $dir/cache: $(ls $dir/cache)"

httpd -f -p 127.0.0.1:8090 -h $dir/cache &
server=$!
for i in $(seq 50); do
    wget -q -O /dev/null http://127.0.0.1:8090/nix-cache-info && break
    sleep 0.1
done
other="local?root=$dir/other"
nix copy --no-check-sigs --from http://127.0.0.1:8090 --to "$other" $path
diff -r $path $dir/other$path || fail "the copy of $path differs"
[ -x $dir/other$path/bin/run ] && [ "$(sh $dir/other$path/link)" = delivered ] ||
    fail "the copy's program does not run"
nix-store --store "$other" --verify-path $path

# A cache that gives other bytes than it promised is found out.
rm -rf "$dir/cache/nar"/*
for nar in $(sed -n 's/^URL: //p' $dir/cache/*.narinfo); do echo junk > $dir/cache/$nar; done
if nix copy --no-check-sigs --from http://127.0.0.1:8090 \
    --to "local?root=$dir/third" $path > $dir/log 2>&1; then
    fail "took a damaged archive: $(cat $dir/log)"
fi
