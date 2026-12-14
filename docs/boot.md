# Boot plan

QEMU is the first supported platform for both architectures.

## UEFI path

Use systemd-boot only. Both `x86_64` and `aarch64` boot from a FAT EFI system partition stored in `build/<arch>/epitaph.img`.

The image layout is:

- `/EFI/BOOT/BOOTX64.EFI` or `/EFI/BOOT/BOOTAA64.EFI`: systemd-boot
- `/EFI/epitaph/loader-<arch>.efi`: Epitaph loader
- `/EFI/epitaph/initramfs-<arch>.cpio`: the initramfs, a `newc` cpio archive built by `cargo xtask initramfs <arch>` from static busybox and the files in `userspace/rootfs/`
- `/loader/loader.conf`
- `/loader/entries/epitaph.conf`

The first milestone is a small Rust UEFI app that prints a hello message to the UEFI console and then waits forever.

## Real hardware

Real hardware comes after image generation and QEMU boot tests are repeatable. Keep the path UEFI-only and add hardware-specific work after the boot image flow is stable.
