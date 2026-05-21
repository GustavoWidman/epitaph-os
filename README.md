# Epitaph

Freestanding Rust and assembly OS scaffold for x86_64 and aarch64.

## Dev shell

Enter the development shell before building:

```sh
nix develop
```

The shell provides Rust with kernel and UEFI targets, QEMU, UEFI firmware, systemd-boot assets, Just, Nushell, mtools, and FAT image utilities.

## Common commands

```sh
just fmt
just check
just check-kernel
just build x86_64
just build aarch64
just image x86_64
just image aarch64
just run-x86_64
just run-aarch64
just test-boot-x86_64
just test-boot-aarch64
just flash x86_64 build/x86_64/epitaph-copy.img
```

`just image <arch>` builds a UEFI loader, assembles `build/<arch>/epitaph.img`, installs systemd-boot, and writes the loader entry. `just flash` copies that image to another file by default. Writing to `/dev/...` requires `--force` through `just flash-force <arch> <destination>` or `cargo xtask flash <arch> <destination> --force`.

## Layout

- `crates/kernel`: freestanding kernel skeleton
- `crates/loader`: minimal UEFI loader that prints to the console
- `crates/xtask`: image assembly, flash, and QEMU entry points
- `loader/`: systemd-boot config templates
- `targets/`: custom target specs kept as references for later nightly work
- `docs/boot.md`: boot notes
