# util-linux's setpriv: a program that Landlock keeps to the files and the
# rights of a few rules.
. /libexec/store/setup.sh
dir=$(mktemp -d)
trap 'rm -rf $dir' EXIT
chmod 755 $dir
mkdir $dir/in $dir/out
chmod 777 $dir/in $dir/out
echo seen > $dir/in/file
echo hidden > $dir/out/file

cat > $dir/in/inside.sh <<'SH'
cat $1/in/file
echo more >> $1/in/file && echo wrote
cat $1/out/file 2> /dev/null || echo no reading
(echo more >> $1/out/file) 2> /dev/null || echo no writing
mv $1/in/file $1/in/moved && echo moved
rm $1/out/file 2> /dev/null || echo no removing
ls / > /dev/null 2>&1 || echo no listing
SH
limited() {
    setpriv --no-new-privs --landlock-access fs \
        --landlock-rule path-beneath:read,execute:/nix \
        --landlock-rule path-beneath:read,write:/dev/null \
        --landlock-rule path-beneath:read,write,make-reg,remove-file:$dir/in \
        "$@" 2>&1
}
want="seen
wrote
no reading
no writing
moved
no removing
no listing"
is "a program within limits" "$(limited sh $dir/in/inside.sh $dir)" "$want"
mv $dir/in/moved $dir/in/file
echo seen > $dir/in/file
is "an ordinary user's" "$(/bin/su user -s /bin/sh -c "
    PATH=$PATH
    $(command -v setpriv) --no-new-privs --landlock-access fs \
        --landlock-rule path-beneath:read,execute:/nix \
        --landlock-rule path-beneath:read:$dir/in \
        cat $dir/in/file $dir/out/file 2>&1
")" "seen
cat: $dir/out/file: Permission denied"
