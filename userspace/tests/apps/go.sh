# runc is a Go program with a runtime, scheduler and signal handlers.
. /libexec/apps/setup.sh
version=$(runc --version)
case "$version" in
    *"runc version"*"go:"*) ;;
    *) fail "$version" ;;
esac
