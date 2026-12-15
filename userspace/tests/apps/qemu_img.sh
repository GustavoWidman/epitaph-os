# QEMU's block layer, which virtual machines keep their disks through, with
# Linux's AIO and with io_uring: patterns written to an image and read back,
# images converted and compared, and queues of 64 requests.
. /libexec/apps/setup.sh
# On the disk: /tmp is in memory.
dir=$(mktemp -d -p $HOME)
trap 'rm -rf $dir' EXIT
cd $dir
for engine in native io_uring; do
    for format in raw qcow2; do
        image=$engine.$format
        qemu-img create -q -f $format $image 256M || fail "create $image"
        qemu-io -f $format -n -i $engine $image \
            -c "aio_write -P 1 0 4M" -c "aio_write -P 2 8M 64k" \
            -c "aio_write -P 3 12345856 4k" -c "aio_write -z 64M 1M" \
            -c "aio_flush" \
            -c "aio_read -P 1 0 4M" -c "aio_read -P 2 8M 64k" \
            -c "aio_read -P 3 12345856 4k" -c "aio_read -P 0 64M 1M" \
            -c "aio_flush" > log || fail "$image: $(cat log)"
        if grep -q -i -E "fail|error" log; then fail "$image: $(cat log)"; fi
        [ $(grep -c "^read" log) = 4 ] || fail "$image was not read: $(cat log)"
        qemu-img bench -f $format -t none -i $engine -w -c 20000 -d 64 $image > log ||
            fail "bench of $image: $(cat log)"
        qemu-img check -q -f qcow2 $engine.qcow2 2> log || [ $format = raw ] ||
            fail "$image is damaged: $(cat log)"
    done
    qemu-img convert -t none -T none -f raw -O qcow2 $engine.raw copy || fail "convert"
    qemu-img compare -q -f raw -F qcow2 $engine.raw copy || fail "the copy differs"
done
