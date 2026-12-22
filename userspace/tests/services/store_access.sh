# Only who may notify the manager can store descriptors with it.
. /usr/lib/epitaph/lib

for access in main:1 all:2; do
    cat > /run/systemd/system/stores.service <<UNIT
[Unit]
StartLimitIntervalSec=0
[Service]
Type=notify
NotifyAccess=${access%:*}
FileDescriptorStoreMax=4
ExecStart=/usr/lib/epitaph/peer store main
UNIT
    systemctl daemon-reload
    systemctl start stores.service || fail "stores.service did not start"
    property stores.service NFileDescriptorStore "${access#*:}"
    systemctl stop stores.service
done
