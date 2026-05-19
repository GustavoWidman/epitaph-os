# Boot plan

QEMU is the first supported platform for both architectures.

## x86_64

Use Limine for BIOS and UEFI. The first bootable artifact should be an ISO that loads the kernel through Limine, writes to serial, and exits only by halting.

## aarch64

Start with QEMU `virt` and UEFI firmware. The first artifact should be a raw disk image with an EFI system partition and a kernel entry path that can print over serial.

## Real hardware

Real desktop hardware comes after image generation and QEMU boot tests are repeatable. Start UEFI-only, then add only the hardware discovery needed for the actual machine.
