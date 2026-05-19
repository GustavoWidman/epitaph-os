# Epitaph

Freestanding Rust and assembly OS scaffold for x86_64 and aarch64.

## Dev shell

Enter the development shell before building kernel targets:

```sh
nix develop
```

The shell provides Rust with `x86_64-unknown-none` and `aarch64-unknown-none`, QEMU, UEFI firmware, NASM, Just, LLD, LLVM tools, xorriso, and mtools.

## Common commands

```sh
just fmt
just check
just build x86_64
just build aarch64
just run-x86_64
just run-aarch64
just test-boot-x86_64
just test-boot-aarch64
```

`run-*` and `test-boot-*` fail until boot image generation exists. That is intentional: the command shape is already there, but the first bootable image should be built after the Limine/UEFI path lands.

## Layout

- `crates/kernel`: freestanding kernel skeleton
- `crates/xtask`: build and QEMU entry points
- `targets/`: custom target specs kept as references for later nightly work
- `docs/boot.md`: boot plan notes
