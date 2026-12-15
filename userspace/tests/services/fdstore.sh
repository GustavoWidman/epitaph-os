# The manager holds a file for a service from one start to the next.
. /usr/lib/epitaph/lib

systemctl start keep.service || fail "keep.service did not start"
property keep.service StatusText 'start 1'
property keep.service NFileDescriptorStore 1
systemctl restart keep.service
property keep.service StatusText 'start 2'
systemctl stop keep.service
property keep.service NFileDescriptorStore 0
systemctl start keep.service
property keep.service StatusText 'start 1'
systemctl stop keep.service
