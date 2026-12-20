# Once the main program starts, post-start and control commands must see
# the same credentials even if their source changes.
. /usr/lib/epitaph/lib
set -eu
cat > /run/watch-credential <<'SCRIPT'
set -eu
file=$CREDENTIALS_DIRECTORY/token
case "$1" in
    pre) echo prepared > /run/source ;;
    main)
        read -r expected < "$file"
        [ "$expected" = prepared ] || exit 1
        echo changed > /run/source
        touch /run/reading
        while [ ! -f /run/end-reading ]; do
            read -r value < "$file" && [ "$value" = "$expected" ] || exit 1
        done
        touch /run/finished
        exec sleep 60 ;;
    post)
        read -r value < "$file"
        [ "$value" = prepared ] || exit 1
        until [ -f /run/reading ]; do sleep 0.01; done ;;
    check)
        read -r value < "$file"
        [ "$value" = prepared ] ;;
esac
SCRIPT
for kind in exec simple; do
    rm -f /run/reading /run/end-reading /run/finished
    cat > /run/systemd/system/reading.service <<UNIT
[Service]
Type=$kind
LoadCredential=token:/run/source
ExecStartPre=/bin/sh /run/watch-credential pre
ExecStart=/bin/sh /run/watch-credential main
ExecStartPost=/bin/sh /run/watch-credential post
ExecStartPost=/bin/sh /run/watch-credential check
ExecReload=/bin/sh /run/watch-credential check
ExecStop=/bin/sh /run/watch-credential check
UNIT
    systemctl daemon-reload
    echo original > /run/source
    systemctl start reading
    systemctl reload reading
    touch /run/end-reading
    until_ test -e /run/finished
    systemctl stop reading
    property reading Result success
    test ! -e /run/credentials/reading.service
done
