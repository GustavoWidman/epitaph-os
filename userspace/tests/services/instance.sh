# A template makes a unit for each name after its @.
. /usr/lib/epitaph/lib

systemctl start 'instance@some-where.service' || fail "the instance did not start"
same "its specifiers" "$(cat /run/instance)" \
    "instance some-where some/where instance@some-where.service"
same "its description" "$(systemctl show -P Description instance@x)" "Is named x"
