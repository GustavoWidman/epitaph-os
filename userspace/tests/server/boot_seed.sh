# A boot loader that takes a random seed finds another one at the next start.
loader=/sys/firmware/efi/efivars/LoaderFeatures-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
unit=systemd-boot-random-seed.service
seed=/boot/loader/random-seed
if [ ! -e "$loader" ]; then
    echo "no boot loader started this kernel"
    exit 77
fi

set -e
systemctl is-active boot.mount "$unit"
first=$(sha256sum "$seed")
systemctl restart "$unit"
second=$(sha256sum "$seed")
size=$(stat -c %s "$seed")
if [ "$size" != 32 ] || [ "$first" = "$second" ]; then
    echo "$size bytes, $first, then $second"
    exit 1
fi
