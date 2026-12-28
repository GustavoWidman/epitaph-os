# The first time zone that somebody sets leaves a clock alone that shows UTC.
. /usr/lib/epitaph/lib

before=$(date +%s)
same "a time zone of an hour ahead" "$(probe zone:-60)" ok
moved=$(($(date +%s) - before))
probe zone:0 > /dev/null
[ "$moved" -ge 0 ] && [ "$moved" -lt 600 ] || fail "the clock moved by $moved s"
