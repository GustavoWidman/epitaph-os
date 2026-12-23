# The manager registers the translator before the tests service starts.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
if [ -e /proc/modules ] || [ "$(cat /etc/test-suite)" != nixos ]; then
    echo "only Epitaph's service manager on Epitaph installs the translator"
    exit 77
fi

native=$(uname -m)
foreign=$(/etc/foreign/uname -m)
case "$native:$foreign" in
    aarch64:x86_64|x86_64:aarch64) ;;
    *) echo "native uname reported $native, foreign uname reported $foreign"; exit 1 ;;
esac

# With boot.epitaph.translator.saveForLogins, a login saves its translations
# where only its user can write.
visitor() {
    HOME=/home/visitor setpriv --reuid visitor --regid users --clear-groups bash --login -c "$1"
}
saved=/home/visitor/.cache/epitaph/translations
test "$(visitor 'echo "$EPITAPH_TRANSLATOR_CACHE"')" = "$saved"
test "$(stat -c %a:%U "$saved")" = 700:visitor
visitor '/etc/foreign/uname -m'
set -- "$saved"/units-*
if [ "$(stat -c %a:%U "$1")" != 600:visitor ]; then
    echo "a login saved no translations of its own in $saved"
    ls -la "$saved"
    exit 1
fi
test "$(EPITAPH_TRANSLATOR_CACHE= visitor 'echo "[$EPITAPH_TRANSLATOR_CACHE]"')" = "[]"
