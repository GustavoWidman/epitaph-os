# shellcheck shell=bash
# Boots the disk of the latest release in QEMU, with its console on this
# terminal. The disk stays as it was downloaded: what the machine writes is
# gone when it powers off. See docs/boot.md.
#
# default.nix puts the programs in PATH and sets FIRMWARE.
set -euo pipefail

# Where the releases are. The tests have a server of their own.
releases=${EPITAPH_RELEASES:-https://github.com/GustavoWidman/epitaph-os/releases}
cache=${XDG_CACHE_HOME:-$HOME/.cache}/epitaph

say() { printf 'epitaph: %s\n' "$*" >&2; }
fail() {
    say "$@"
    exit 1
}

host=$(uname -m)
[ "$host" != arm64 ] || host=aarch64
arch=${1:-$host}
if [ $# -gt 1 ] || { [ "$arch" != x86_64 ] && [ "$arch" != aarch64 ]; }; then
    fail "usage: nix run github:GustavoWidman/epitaph-os [-- x86_64 | aarch64]"
fi
mkdir -p "$cache"

# Each start downloads to names of its own and renames what is complete, so
# that two at once do not meet and one that was killed leaves no image.
part=
# QEMU changes the settings of the terminal, and one that is killed leaves them
# changed.
settings=$(stty -g 2> /dev/null) || settings=
# On macOS stty complains of settings that it has made.
trap 'rm -f ${part:+"$part" "$part.zst"}
    [ -z "$settings" ] || stty "$settings" 2> /dev/null || true' EXIT

# Downloads the image of the release $1 to $2.
download() {
    local name=epitaph-run-$arch.img.zst from=$releases/download/$1 size sum
    sum=$(curl -fsSL --retry 2 "$from/$name.sha256") || return
    size=$(curl -fsSLI -o /dev/null -w '%header{content-length}' "$from/$name") || return
    say "downloading ${1#v} for $arch, $((size / 1048576)) MiB, to $cache"
    find "$cache" -name '.part.*' -mtime +0 -delete
    part=$(mktemp "$cache/.part.XXXXXX") || return
    curl -fL --retry 2 --progress-bar -o "$part.zst" "$from/$name" || return
    if [ "$(sha256sum < "$part.zst")" != "${sum%% *}  -" ]; then
        say "the download is not what the release's checksum says"
        return 1
    fi
    zstd -dqf --sparse "$part.zst" -o "$part" && rm "$part.zst" && mv "$part" "$2"
}

# The newest image that is here already.
newest() {
    find "$cache" -name "$arch-v*.img" | sort -V | tail -n 1
}

# The page of the latest release has its tag at the end of its address.
latest=$(curl -fsSLI --connect-timeout 10 -o /dev/null -w '%{url_effective}' "$releases/latest") || latest=
latest=${latest##*/}
image=$cache/$arch-$latest.img
if [[ $latest != v* ]]; then
    image=$(newest)
    [ -n "$image" ] || fail "cannot reach $releases, and no image for $arch is in $cache"
    say "cannot reach $releases"
elif [ ! -e "$image" ]; then
    if ! download "$latest" "$image"; then
        image=$(newest)
        [ -n "$image" ] || fail "could not download the image of $latest for $arch"
        say "could not download the image of $latest"
    fi
fi
# The images of other releases. A machine that runs from one keeps it open.
find "$cache" -name "$arch-v*.img" ! -name "${image##*/}" -delete

# As `cargo xtask run` starts them.
case $arch in
x86_64)
    flash=(x86_64-code i386-vars)
    machine=(-machine q35)
    cpu=qemu64,+rdrand,+rdtscp,+smep,+smap,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16
    cpu+=,+lahf-lm,+avx,+avx2,+bmi1,+bmi2,+f16c,+fma,+abm,+movbe,+xsave,+xsaveopt
    ;;
aarch64)
    flash=(aarch64-code arm-vars)
    machine=(-machine 'virt,gic-version=3')
    cpu=neoverse-n1
    ;;
esac
accel=tcg
if [ "$arch" = "$host" ]; then
    if [ -w /dev/kvm ]; then
        accel=kvm cpu=host
    elif [ "$(/usr/sbin/sysctl -n kern.hv_support 2> /dev/null)" = 1 ]; then
        accel=hvf cpu=host
    fi
fi
version=${image##*-v}
say "starting ${version%.img} for $arch; \`exit\` powers it off, Ctrl-A x stops it at once"
if [ "$arch" != "$host" ]; then
    say "this machine is $host, so $arch is emulated, which is many times slower"
elif [ $accel = tcg ]; then
    say "/dev/kvm is not open to you, so the machine is emulated, which is many times slower"
fi

# systemd-boot adds this to the kernel's command line. A serial console knows
# neither the type nor the size of the terminal at its other end.
options=
[[ ! ${TERM:-} =~ ^[A-Za-z0-9._+-]+$ ]] || options=TERM=$TERM
if size=$(stty size 2> /dev/null) && [ "$size" != "0 0" ]; then
    options+=" terminal=${size/ /x}"
fi

status=0
"qemu-system-$arch" "${machine[@]}" -accel $accel -cpu "$cpu" -smp 4 -m 4G \
    -drive "if=pflash,format=raw,readonly=on,file=$FIRMWARE/edk2-${flash[0]}.fd" \
    -drive "if=pflash,format=raw,snapshot=on,file=$FIRMWARE/edk2-${flash[1]}.fd" \
    -drive "if=none,id=disk,format=raw,snapshot=on,file=${image//,/,,}" \
    -device virtio-blk-pci,drive=disk,bootindex=0 -boot menu=on,splash-time=0 \
    -device virtio-rng-pci -nic user,model=virtio-net-pci \
    -smbios "type=11,value=io.systemd.boot.kernel-cmdline-extra=${options# }" \
    -display none -no-reboot -run-with exit-with-parent=on \
    -chardev stdio,id=console,mux=on,signal=off \
    -serial chardev:console -mon chardev=console || status=$?
exit $status
