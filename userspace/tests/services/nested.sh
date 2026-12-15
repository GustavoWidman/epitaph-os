# A service gets its directories, and what it puts in the place of one is not
# followed.
. /usr/lib/epitaph/lib

systemctl start nested.service || fail "nested.service did not start"
for directory in nested nested/inner; do
    same "/var/lib/$directory" "$(stat -c '%a %U' /var/lib/$directory)" "700 user"
done
systemctl stop nested.service
mkdir -m 750 /run/roots
rmdir /var/lib/nested/inner
ln -s /run/roots /var/lib/nested/inner
chown -h user /var/lib/nested/inner
systemctl start nested.service 2> /dev/null && fail "it started with a link for a directory"
property nested.service ExecMainStatus 238
same "what the link leads to" "$(stat -c '%a %U' /run/roots)" "750 root"
