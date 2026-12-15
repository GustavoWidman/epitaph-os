# A store that takes writes over one that takes none: an overlay on /nix/store
# and one on /nix/var, as the images that NixOS runs from a read-only disk
# have. nix puts paths into it, and the disk has none of them afterwards.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT
before=$(ls /nix/store | wc -l)
echo text > $dir/file
export dir
out=$(unshare -m /nix/profile/bin/bash -eu <<'SH'
is() { [ "$2" = "$3" ] || { echo "$1 gave '$2', not '$3'"; exit 1; }; }
mkdir $dir/layers
mount -t tmpfs -o mode=755 tmpfs $dir/layers
for part in store var; do
    mkdir -p $dir/layers/$part/upper $dir/layers/$part/work
    mount --bind -o ro /nix/$part /nix/$part
    mount -t overlay overlay -o \
        lowerdir=/nix/$part,upperdir=$dir/layers/$part/upper,workdir=$dir/layers/$part/work \
        /nix/$part
done
added=$(nix-store --add $dir/file)
is "the new path" "$(cat $added)" text
is "its mode" "$(stat -c %a $added)" 444
nix-store --verify-path $added
is "where it is" "$(ls $dir/layers/store/upper | grep -v '\.lock$' | grep -c -- -file)" 1
built=$(nix-build --no-out-link -E "derivation {
    name = \"built\"; system = builtins.currentSystem; builder = \"$BASH_PATH/bin/bash\";
    args = [ \"-c\" \"$COREUTILS_PATH/bin/cp -r $BASH_PATH/bin \\\$out\" ]; }" 2> $dir/log) || {
    cat $dir/log; exit 1; }
is "a program that was built" "$($built/bash -c 'echo runs')" runs
nix-store --delete $added > /dev/null 2>&1
is "what was deleted" "$(ls $added 2> /dev/null | wc -l)" 0
$(readlink /nix/profile/bin/ls) -l $(readlink /nix/profile/bin/bash) > /dev/null
echo done
SH
) || fail "$out"
is "the session" "$out" "done"
is "the disk" "$(ls /nix/store | wc -l)" "$before"
