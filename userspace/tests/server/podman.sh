# Podman runs containers as root and as a user with ids of their own, without
# a server.
PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
bash=$(readlink -f "$(command -v bash)")
tools=$(dirname "$(readlink -f "$(command -v cat)")")
mkdir -p /tmp/podman/etc
echo layered > /tmp/podman/etc/below
tar -C /tmp/podman -cf /tmp/podman.tar .
chmod 644 /tmp/podman.tar
cat > /tmp/podman.sh <<SCRIPT
podman import -q /tmp/podman.tar tested > /dev/null || exit 1
podman run --rm --hostname inside --volume /nix/store:/nix/store:ro --env PATH="$tools" tested \
    "$bash" -c 'cat /etc/below; echo changed > /etc/below; cat /etc/below; echo "\$HOSTNAME \$(id -u)"; stat -f -c %T /'
SCRIPT
want="layered
changed
inside 0
overlayfs"
failed=0
if ! said=$(bash /tmp/podman.sh 2>&1) || [ "$said" != "$want" ]; then
    echo "as root: $said"
    failed=1
fi
# The rootless run needs a PAM login and a user manager. Only the
# systemd boot has logind and user managers.
if [ "$(cat /etc/test-suite)" = server-epitaph ]; then
    exit "$failed"
fi
said=$(systemd-run --quiet --wait --pipe --uid=visitor --property=PAMName=login --property=Delegate=yes \
    --setenv=PATH="$PATH" bash /tmp/podman.sh 2>&1)
[ "$said" = "$want" ] || { echo "as a user: $said"; failed=1; }
exit $failed
