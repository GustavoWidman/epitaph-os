# A oneshot's file lives through the job and is gone at UnitRemoved.
. /usr/lib/epitaph/lib

/usr/lib/epitaph/peer bus transient || fail "transient service"
same "oneshot output" "$(cat /run/transient-result)" ran
