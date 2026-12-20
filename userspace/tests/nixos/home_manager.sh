# Compare both disks with the generation, and the compiled installation
# directly with a second installation by the stock driver.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
unit=home-manager-reader.service
systemctl is-active "$unit"
suite=$(cat /etc/test-suite)
if [ "$suite" = nixos ]; then
    test "$(systemctl show -P ExecMainPID "$unit")" = 0
    case " $(systemctl show -P After systemd-user-sessions.service) " in
        *" $unit "*) echo "login still waits for $unit"; exit 1 ;;
    esac
    systemctl is-active epitaph-home-manager-reader.service
else
    test "$(systemctl show -P ExecMainPID "$unit")" -gt 0
fi

setpriv --reuid reader --regid users --init-groups env -i HOME=/home/reader USER=reader \
    PATH="/etc/profiles/per-user/reader/bin:$PATH" sh -eu -s "$suite" <<'CHECK'
cd "$HOME"
generation=$(readlink -e /etc/test-home)
files=$(readlink -e "$generation/home-files")
bat_cache=.cache/bat
snapshot() {
    find "$files" \( -type l -o -type f \) -printf '%P\n' | sort |
    while read -r name; do
        test "$(readlink "$name")" = "$files/$name"
        test "$(stat -c %U "$name")" = reader
        printf '%s %s\n' "$name" "$(readlink "$name")"
    done
    test "$(cat note)" = managed
    test "$(cat note.bak)" = original
    test "$(cat tree/a)" = first
    test "$(cat tree/sub/b)" = second
    test "$(bin/example)" = example
    test -d .ssh/control
    test "$(stat -c %U .ssh/control)" = reader
    test "$(cat changes)" = first
    test "$(wc -l < changes)" = 1
    test "$(stat -c %U changes)" = reader
    for path in .local/state/home-manager/gcroots/current-home .local/state/nix/profiles/home-manager; do
        test "$(readlink -e "$path")" = "$generation"
        readlink "$path"
    done
    for file in metadata.yaml syntaxes.bin themes.bin; do
        test -s "$bat_cache/$file"
        test "$(stat -c %U "$bat_cache/$file")" = reader
    done
    grep -F "bat_version: $(bat --version | cut -d ' ' -f 2)" "$bat_cache/metadata.yaml"
    before=$(stat -c '%i %y' "$bat_cache"/*)
    bat --paging=never --color=always --language=sh bin/example > /dev/null
    test "$before" = "$(stat -c '%i %y' "$bat_cache"/*)"
    bat --list-themes
    bat --list-languages | grep -F EpitaphExample
}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
snapshot > "$tmp/actual"
if [ "$1" = nixos ]; then
    # Keep the original tree on the same filesystem, including symlinks
    # and the numbered profile. The test disk is disposable.
    mkdir .saved
    find . -mindepth 1 -maxdepth 1 ! -name .saved -exec mv -t .saved -- {} +
    printf original > note
    HOME_MANAGER_BACKUP_EXT=bak "$generation/activate" --driver-version 0
    snapshot > "$tmp/stock"
    diff -u "$tmp/stock" "$tmp/actual"
    mkdir .stock
    find . -mindepth 1 -maxdepth 1 ! -name .saved ! -name .stock -exec mv -t .stock -- {} +
    find .saved -mindepth 1 -maxdepth 1 -exec mv -t . -- {} +
    rmdir .saved
    rm -rf .stock
fi
CHECK
