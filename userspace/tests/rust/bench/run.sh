#!/bin/sh
# Run from the repository root. Build once, then boot both kernels per sample.
set -eu
suite=userspace/tests/rust
out=build/queue-bench
build_server() {
    shell=$1 target=$2 name=$3
    shift 3
    nix develop "$shell" -c cargo build --release --target "$target" \
        --manifest-path "$out/Cargo.toml" --target-dir "$out" "$@"
    cp "$out/$target/release/queue-bench" "$out/$name"
}

if [ "${1-}" = build ]; then
    mkdir -p "$out/src"
    cp "$suite/bench/"Cargo.* "$out/"
    cp "$suite/bench/src/main.rs" "$out/src/"
    touch "$out/src/main.rs"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
    build_server . aarch64-unknown-linux-musl linux --locked
    build_server .#epitaph aarch64-unknown-epitaph epoll --locked
    build_server .#epitaph aarch64-unknown-epitaph native \
        --config "patch.crates-io.mio.path='$PWD/userspace/mio'"
    exit
fi

# Short shell tests install the same generator alongside each server.
for name in linux epoll native attached; do
    test ! -e "userspace/rootfs/server-$name"
    test ! -e "$suite/measure_$name.sh"
done
cleanup() {
    for name in linux epoll native attached; do
        rm -f "$suite/measure_$name.sh"
    done
    for name in linux epoll native; do
        rm -f "userspace/rootfs/server-$name"
    done
}
trap cleanup EXIT
for name in linux epoll native; do
    cp "$out/$name" "userspace/rootfs/server-$name"
    echo "exec /server-$name /server-linux > /dev/console" > "$suite/measure_$name.sh"
done
{
    echo 'export MIO_EPITAPH_TCP=1'
    cat "$suite/measure_native.sh"
} > "$suite/measure_attached.sh"

samples=${1:-5}
i=1
while [ "$i" -le "$samples" ]; do
    for kernel in linux epitaph; do
        set -- rust::measure_linux
        expected=16
        if [ "$kernel" = epitaph ]; then
            expected=64
            set -- "$@" rust::measure_epoll rust::measure_native rust::measure_attached
        fi
        cargo xtask test "$@" --arch aarch64 --jobs 2 --release --kernel "$kernel"
        cp "build/test-logs/$kernel-aarch64-smp4-boot-rust.log" "$out/$kernel-$i.log"
        grep -E 'EPT test measure_.* start|^bench ' "$out/$kernel-$i.log"
        if [ "$(grep -c '^bench ' "$out/$kernel-$i.log")" -ne "$expected" ]; then
            echo "incomplete $kernel sample $i" >&2
            exit 1
        fi
    done
    i=$((i + 1))
done
