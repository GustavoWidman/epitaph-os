# The store paths that came with the disk hash to what the binary cache
# they are from recorded.
. /libexec/store/setup.sh
nix-store --verify-path $(nix-store --query --requisites $BASH_PATH)
