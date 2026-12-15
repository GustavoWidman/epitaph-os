# Garbage collection: what a root leads to stays, the rest goes, and the
# store's files are all as the database says.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT

cat > $dir/build.nix <<'NIX'
let run = import /libexec/store/run.nix;
in rec {
  needed = run "needed" "echo needed > $out";
  kept = run "kept" "ln -s ${needed} $out";
  dropped = run "dropped" "mkdir -p $out/a/b; seq 1000 > $out/a/b/c";
}
NIX
kept=$(nix-build -o $dir/result -A kept $dir/build.nix 2> $dir/log) || fail "$(cat $dir/log)"
needed=$(readlink $kept)
dropped=$(nix-build --no-out-link -A dropped $dir/build.nix 2> $dir/log) || fail "$(cat $dir/log)"
[ -e $kept ] && [ -e $needed ] && [ -e $dropped ] || fail "missing before the collection"

nix-collect-garbage > $dir/log 2>&1 || fail "the collection failed: $(cat $dir/log)"
[ -e $kept ] && [ -e $needed ] || fail "collected what is in use: $(cat $dir/log)"
[ ! -e $dropped ] || fail "kept $dropped: $(cat $dir/log)"
[ -x $BASH_PATH/bin/bash ] || fail "collected bash: $(cat $dir/log)"

rm $dir/result
nix-collect-garbage > $dir/log 2>&1 || fail "the collection failed: $(cat $dir/log)"
[ ! -e $kept ] && [ ! -e $needed ] || fail "kept what nothing uses: $(cat $dir/log)"
nix-store --verify || fail "the store is not as the database says"
