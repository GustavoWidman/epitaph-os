# Read by every script of the suite: nix on the store the disk came with. The
# first one to run tells nix's database of the paths, and keeps the programs
# from being collected.
set -eu
exec 2>&1
PATH=/nix/profile/bin:/bin:/sbin
HOME=/root
# The store path of the package that the profile has the command `$1` from.
package() {
    local command=$(readlink /nix/profile/bin/$1)
    echo ${command%/bin/*}
}
BASH_PATH=$(package bash)
COREUTILS_PATH=$(package ls)
export PATH HOME BASH_PATH COREUTILS_PATH
fail() { echo "$*"; exit 1; }

if [ ! -e /nix/var/nix/gcroots/nix ]; then
    mkdir -p /nix/var/nix/gcroots /etc/nix
    cat > /etc/nix/nix.conf <<'CONF'
build-users-group =
sandbox = false
substituters =
experimental-features = nix-command
CONF
    nix-store --load-db < /nix/registration
    ln -s $BASH_PATH /nix/var/nix/gcroots/bash
    ln -s $COREUTILS_PATH /nix/var/nix/gcroots/coreutils
    ln -s $(package nix) /nix/var/nix/gcroots/nix
fi
