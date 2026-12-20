# Named credentials are optional. An absolute source must exist.
. /usr/lib/epitaph/lib

mkdir -p /etc/credstore /run/credstore /usr/lib/credstore /run/credentials/@system
echo vendor > /usr/lib/credstore/sample
echo runtime > /run/credstore/sample
echo local > /etc/credstore/sample
echo inherited > /run/credentials/@system/inherited
ln -s /run/credstore/sample /run/credstore/linked
same "named credentials" "$(as_service 'LoadCredential=sample
LoadCredential=renamed:linked
LoadCredential=inherited
LoadCredential=absent' 'cd "$CREDENTIALS_DIRECTORY" && cat sample renamed inherited && test ! -e absent')" "local runtime inherited"
rm /etc/credstore/sample
same "runtime store" "$(as_service 'LoadCredential=sample' 'cat "$CREDENTIALS_DIRECTORY/sample"')" runtime
rm /run/credstore/sample
same "vendor store" "$(as_service 'LoadCredential=sample' 'cat "$CREDENTIALS_DIRECTORY/sample"')" vendor
same "missing source" "$(as_service 'LoadCredential=missing:/run/no-such-file' true)" "status 243"

mkdir -p /run/tree/sub
echo first > /run/tree/file
echo second > /run/tree/sub/file
ln -s file /run/tree/link
ln -s .. /run/tree/sub/loop
same "credential tree" "$(as_service 'LoadCredential=tree:/run/tree' 'cd "$CREDENTIALS_DIRECTORY" && ls && cat tree_file tree_sub_file')" "tree_file tree_sub_file first second"
echo fallback > /etc/credstore/inherited
same "received credentials take priority" "$(as_service 'LoadCredential=inherited' 'cat "$CREDENTIALS_DIRECTORY/inherited"')" inherited
same "defaults" "$(as_service 'LoadCredential=absent
SetCredential=absent:default
LoadCredential=sample
SetCredential=sample:default' 'cd "$CREDENTIALS_DIRECTORY" && cat absent; echo; cat sample')" "default vendor"
same "the last setting wins" "$(as_service 'LoadCredential=twice:/run/no-such-file
LoadCredential=twice:inherited
SetCredential=again:first
SetCredential=again:second' 'cd "$CREDENTIALS_DIRECTORY" &&
    printf "inherited\n" | cmp - twice && printf second | cmp - again && echo correct')" correct
