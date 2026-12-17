# The manager registers the translator before the tests service starts.
set -eu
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
