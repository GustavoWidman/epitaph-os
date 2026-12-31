# fuse-overlayfs by itself, as people mount it where the kernel's overlay does
# not do: what is in several layers, changes, files of all lengths, and files
# that get shorter in a layer while somebody reads them. Its server puts the
# header of an answer and the data of a file in a pipe, and corrects the length
# in the header if the file had less than was asked for.
. /libexec/apps/setup.sh
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; }
chmod 666 /dev/fuse
dir=$(mktemp -d)
all=$dir/all
fresh=$dir/fresh
trap 'umount -l $all $fresh 2> /dev/null || true; rm -rf --one-file-system $dir' EXIT
# No answer takes this long. A read without one does not end by itself.
within() { timeout -s KILL 20 "$@"; }

mkdir -p $dir/low/sub $dir/low/old $dir/mid/sub $dir/up $dir/work $all $fresh
echo lowest > $dir/low/text
echo middle > $dir/mid/text
echo below > $dir/low/sub/below
echo above > $dir/mid/sub/above
echo old > $dir/low/old/file
for i in $(seq 1000); do echo $i > $dir/low/sub/file-$i; done
lengths="0 1 4095 4096 4097 8191 8192 8193 10000 131071 131072 131073 1000001"
for length in $lengths; do head -c $length /dev/urandom > $dir/low/of-$length; done
head -c 200000 /dev/urandom > $dir/whole
for name in cut emptied; do cp $dir/whole $dir/low/$name; done

fuse-overlayfs -o lowerdir=$dir/mid:$dir/low,upperdir=$dir/up,workdir=$dir/work $all
is "the type" "$(stat -f -c %T $all)" fuse
is "the upper of two" "$(within cat $all/text)" middle
is "what both have" "$(cd $all/sub && within cat below above | tr '\n' ' ')" "below above "
is "a listing" "$(within ls $all/sub | sort | uniq | wc -l)" 1002
for length in $lengths; do
    within cmp $all/of-$length $dir/low/of-$length || fail "a file of $length bytes"
done

echo changed > $all/text
echo more >> $all/sub/below
rm $all/sub/file-7
rm -r $all/old
mkdir $all/old
mv $all/of-10000 $all/moved
is "a change" "$(within cat $all/text) $(cat $dir/mid/text)" "changed middle"
is "a file that was copied up" "$(within cat $all/sub/below | tr '\n' ' ')" "below more "
is "what is in the layer above" "$(cat $dir/up/sub/below | tr '\n' ' ')" "below more "
is "a listing after a removal" "$(within ls $all/sub | wc -l)" 1001
is "a directory made anew" "$(within ls -A $all/old)" ""
within cmp $all/moved $dir/low/of-10000 || fail "a file that moved"

# The kernel knows how long these were, and asks for as much.
within ls -l $all/cut $all/emptied > /dev/null
truncate -s 9000 $dir/low/cut
truncate -s 0 $dir/low/emptied
for name in cut emptied; do
    within cat $all/$name > $dir/got || fail "no end of a read of a file that was $name"
    len=$(stat -c %s $dir/low/$name)
    echo "$name: $(stat -c %s $dir/got) bytes"
    cmp -n $len $dir/got $dir/whole || fail "what is left of a file that was $name"
    tail -c +$((len + 1)) $dir/got | tr -d '\0' | cmp - /dev/null ||
        fail "bytes past the end of a file that was $name"
done

# Again and again while it is read, by a mount that keeps nothing.
cp $dir/whole $dir/low/changing
fuse-overlayfs -o timeout=0,lowerdir=$dir/low $fresh
while [ ! -e $dir/over ]; do
    for length in 9000 150000 0 70000; do
        truncate -s $length $dir/low/changing
        dd if=$dir/whole of=$dir/low/changing conv=notrunc bs=200000 status=none
    done
done &
for i in $(seq 300); do
    within cat $fresh/changing > $dir/got || {
        touch $dir/over
        fail "no end of read $i of a file that changes"
    }
done
touch $dir/over
wait $!
# With a cache that writes back, the length is the one that the kernel knows.
within cat $fresh/changing > $dir/got || fail "no end of a read of the file once it stays"
cmp -n $(stat -c %s $dir/got) $dir/got $dir/whole || fail "the file once it stays"
is "the first mount" "$(within cat $all/text)" changed
umount $all
umount $fresh
