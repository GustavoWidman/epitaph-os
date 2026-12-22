# liburing's own tests of io_uring, as nixpkgs' version of it has them.
. /libexec/store/setup.sh

# Those that are not run here, and why. They have the same reason to fail,
# or the same time to take, on every machine.
left_out() {
    case $1 in
    # Take 2 seconds and more, or 4 on an emulated processor: they are in
    # `apps::liburing`.
    232c93d07b74 | 35fa71a030ca | cq-overflow | defer | defer-tw-timeout) ;;
    epwait | fdinfo-sqpoll | file-register | file-verify | futex | io-cancel) ;;
    link_drain | min-timeout | nop | pipe-bug | poll-cancel-ton | poll-many) ;;
    poll-mshot-update | poll-race-mshot | pollfree | read-before-exit) ;;
    sendmsg_iov_clean | sq-poll-kthread | timeout | timeout-new | wait-timeout) ;;
    waitid | wakeup-hang) ;;
    # Take 15 seconds and more.
    multicqes_drain | read-mshot) ;;
    # Wants a wait to end within 2 to 5 ms of its time, and the sleeping
    # processor of a virtual machine may wake up later.
    min-timeout-wait) ;;
    # Wants a host that answers for an address nobody has.
    conn-unreach) ;;
    # Closes descriptor 0 twice. The second time it is the ring that its other
    # thread is about to wait on, which loses what came for it unless that
    # thread is faster.
    socket) ;;
    # Fails on Linux too, and Epitaph does not resize rings.
    resize-rings) ;;
    # Wants a wait for any request of a ring to count as one for a disk.
    iowait) ;;
    # Wants a Unix socket to count what is sent as Linux does.
    poll) ;;
    # Wants a TCP socket to take less than a mebibyte that nobody reads.
    recvsend_bundle-inc) ;;
    # Want socket options that Epitaph lacks: IP_RECVORIGDSTADDR,
    # SO_ZEROCOPY and SO_TIMESTAMPING.
    recv-multishot | sendzc-bug | timestamp | timestamp-bug) ;;
    # Wants MSG_MORE to make one datagram of several.
    send-zerocopy) ;;
    # What others run.
    exec-target) ;;
    *) return 1 ;;
    esac
}

names=
for test in $(package liburing-tests)/bin/*.t; do
    name=$(basename $test .t)
    left_out $name || names="$names $name"
done
liburing-tests $names
