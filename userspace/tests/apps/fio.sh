# fio writes a file at random through io_uring and through Linux's AIO,
# checks every block of it, and says how many random reads a second each
# engine gets out of the disk.
. /libexec/apps/setup.sh
# On the disk: /tmp is in memory.
dir=$(mktemp -d -p $HOME)
trap 'rm -rf $dir' EXIT
cd $dir
# verified <engine> <option>...: random writes, then reads that compare the
# checksum of each block.
verified() {
    local engine=$1
    shift
    fio --name=verified --filename=file --size=32M --bs=4k --rw=randwrite \
        --iodepth=32 --ioengine=$engine --verify=crc32c --verify_fatal=1 \
        --verify_state_save=0 "$@" > log || fail "$engine $*: $(tail -n 20 log)"
}
verified io_uring --direct=1
verified io_uring --direct=0 --fsync=64
verified io_uring --direct=1 --fixedbufs --registerfiles --iodepth_batch=8
verified io_uring --direct=1 --sqthread_poll --registerfiles
verified libaio --direct=1
verified libaio --direct=1 --iodepth_batch=8 --iodepth_batch_complete_max=8
verified libaio --direct=0

# reads <name> <engine> <option>...: random direct reads at a depth of 32. The
# eighth field of what fio prints for scripts is the reads a second.
reads() {
    local name=$1 engine=$2
    shift 2
    fio --name=reads --filename=large --size=256M --bs=4k --rw=randread \
        --norandommap --time_based --runtime=3 --direct=1 --iodepth=32 \
        --ioengine=$engine --minimal "$@" > log || fail "$engine $*: $(cat log)"
    echo "bench fio_randread_$name $(cut -d ';' -f 8 log) reads/s" > /dev/console
}
fio --name=lay --filename=large --size=256M --bs=1M --rw=write --end_fsync=1 \
    > log || fail "$(cat log)"
reads io_uring io_uring
reads io_uring_fixed io_uring --fixedbufs --registerfiles
reads libaio libaio
reads psync psync --iodepth=1
