# Timings of nix, each printed as one line `bench <name> <value> ms` to
# /dev/console, where it lands in the boot's log on any kernel. The numbers
# are not judged.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT
timed() {
    local name=$1 start=$(date +%s%N)
    shift
    "$@" > $dir/log 2>&1 || fail "$* failed: $(cat $dir/log)"
    echo "bench $name $(( ($(date +%s%N) - start) / 1000000 )) ms" > /dev/console
}

cat > $dir/build.nix <<'NIX'
let run = import /libexec/store/run.nix;
in builtins.genList (n: run "timed-${toString n}" "echo ${toString n} > $out") 10
NIX
nix --version > /dev/null
timed nix_start nix --version
timed nix_evaluate nix-instantiate --eval -E \
    "builtins.foldl' (a: b: a + b) 0 (builtins.genList (x: x) 300000)"
timed nix_build_10 nix-build --no-out-link $dir/build.nix
timed nix_build_none nix-build --no-out-link $dir/build.nix
