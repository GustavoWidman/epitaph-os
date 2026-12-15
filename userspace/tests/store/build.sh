# Builds: derivations that depend on each other, side by side, then again
# without doing anything, then once more to compare; and one that fails.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT

cat > $dir/build.nix <<'NIX'
let
  run = import /libexec/store/run.nix;
  leaf = n: run "leaf-${toString n}" "mkdir $out; echo ${toString n} > $out/number";
  leaves = builtins.genList leaf 8;
in {
  joined = run "joined" ''
    cat ${builtins.concatStringsSep " " (map (leaf: "${leaf}/number") leaves)} > $out
    ln -s $out $TMPDIR/self
    test "$(readlink $TMPDIR/self)" = $out
  '';
  broken = run "broken" "echo about to fail; exit 3";
}
NIX

out=$(nix-build --no-out-link -j4 -A joined $dir/build.nix 2> $dir/log) ||
    fail "the build failed: $(cat $dir/log)"
[ "$(grep -c '^building ' $dir/log)" = 9 ] || fail "not 9 builds: $(cat $dir/log)"
[ "$(tr '\n' ' ' < $out)" = "0 1 2 3 4 5 6 7 " ] || fail "$out holds $(cat $out)"
[ "$(stat -c '%a %u %g %Y' $out)" = "444 0 0 1" ] ||
    fail "$out has mode, owner and mtime $(stat -c '%a %u %g %Y' $out)"

again=$(nix-build --no-out-link -A joined $dir/build.nix 2> $dir/log)
[ "$again" = "$out" ] || fail "built $again, then $out"
grep '^building ' $dir/log && fail "built what was there"

nix-build --no-out-link --check -A joined $dir/build.nix > /dev/null 2> $dir/log ||
    fail "two builds differ: $(cat $dir/log)"
drv=$(nix-store --query --deriver $out)
inputs=$(nix-store --query --references $drv | grep -c 'leaf-.*\.drv$')
[ "$inputs" = 8 ] || fail "$drv refers to $inputs leaves"

status=0
nix-build --no-out-link -A broken $dir/build.nix > $dir/log 2>&1 || status=$?
[ $status = 100 ] || fail "a failed build exits with $status: $(cat $dir/log)"
grep -q "exit code 3" $dir/log && grep -q "about to fail" $dir/log ||
    fail "a failed build prints $(cat $dir/log)"
