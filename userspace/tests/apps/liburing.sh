# The tests of liburing that take too long for `store::liburing`.
. /libexec/apps/setup.sh
liburing-tests pollfree cq-overflow timeout wait-timeout 232c93d07b74 \
    35fa71a030ca defer defer-tw-timeout epwait fdinfo-sqpoll file-register \
    file-verify futex io-cancel link_drain min-timeout nop pipe-bug \
    poll-cancel-ton poll-many poll-mshot-update poll-race-mshot \
    read-before-exit sendmsg_iov_clean sq-poll-kthread timeout-new waitid \
    wakeup-hang
