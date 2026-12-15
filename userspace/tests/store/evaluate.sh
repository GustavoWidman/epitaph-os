# The evaluator: recursion, strings, sets, files it imports, and an error
# with its message and status.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT

cat > $dir/numbers.nix <<'NIX'
let fib = n: if n < 2 then n else fib (n - 1) + fib (n - 2);
in { small = builtins.genList fib 12; big = fib 18; }
NIX
cat > $dir/main.nix <<'NIX'
let
  numbers = import ./numbers.nix;
  text = builtins.readFile ./words.txt;
in {
  inherit (numbers) small big;
  words = builtins.filter builtins.isString (builtins.split "[ \n]+" text);
  json = builtins.fromJSON ''{"a": [1, 2.5, null]}'';
  hash = builtins.hashString "sha256" "epitaph";
  files = builtins.attrNames (builtins.readDir ./.);
}
NIX
echo "here lies epitaph" > $dir/words.txt

out=$(nix-instantiate --eval --strict --json $dir/main.nix)
want='{"big":2584,"files":["main.nix","numbers.nix","words.txt"],"hash":"'$(printf epitaph | sha256sum | cut -d' ' -f1)'","json":{"a":[1,2.5,null]},"small":[0,1,1,2,3,5,8,13,21,34,55,89],"words":["here","lies","epitaph",""]}'
[ "$out" = "$want" ] || fail "evaluated to $out, not $want"

status=0
out=$(nix-instantiate --eval -E 'throw "no such grave"' 2>&1) || status=$?
[ $status = 1 ] || fail "an error exits with $status: $out"
case $out in *"no such grave"*) ;; *) fail "the error prints $out" ;; esac
