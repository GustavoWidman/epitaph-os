# The manager forgets units that somebody only asked about.
. /usr/lib/epitaph/lib

/usr/lib/epitaph/peer asks || fail "questions leave something behind"
