# Use the systemd client with the system manager on both NixOS boots.
set -eu
export PATH=/run/current-system/sw/bin:$PATH
mkdir -p /run/credstore
trap 'rm -f /run/transient-source /run/credstore/epitaph-transient-test /run/transient-env' EXIT
printf 'path' > /run/transient-source
printf 'store' > /run/credstore/epitaph-transient-test

run() {
    timeout 10 systemd-run --quiet --wait --pipe --collect --expand-environment=no --setenv=PATH=/run/current-system/sw/bin "$@"
}

said=$(run -p LoadCredential=file:/run/transient-source \
    -p LoadCredential=epitaph-transient-test -p SetCredential=inline:value \
    sh -ec 'cd "$CREDENTIALS_DIRECTORY" && cat file epitaph-transient-test inline')
test "$said" = pathstorevalue

# ImportCredential requires enumeration of credentials by the manager.
if [ "$(cat /proc/1/comm)" = systemd ]; then
    said=$(run -p 'ImportCredential=epitaph-transient-*' sh -ec 'cat "$CREDENTIALS_DIRECTORY/epitaph-transient-test"')
    test "$said" = store
else
    if said=$(run -p 'ImportCredential=epitaph-transient-*' true 2>&1); then
        exit 1
    fi
    echo "$said" | grep -F 'Cannot set property ImportCredential'
fi

echo TRANSIENT_SAMPLE=from-file > /run/transient-env
said=$(run -p EnvironmentFile=/run/transient-env -p UMask=0077 \
    -p RuntimeDirectory=epitaph-transient-test -p LimitNOFILE=512 \
    sh -ec 'cd "$RUNTIME_DIRECTORY" && : > sample && echo "$TRANSIENT_SAMPLE" && stat -c %a sample && ulimit -n')
test "$said" = "from-file
600
512"
