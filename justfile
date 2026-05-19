set shell := ["nu", "-c"]

default:
    just --list

fmt:
    cargo fmt --all

check:
    cargo check --workspace

check-kernel:
    cargo check -p kernel --target x86_64-unknown-none
    cargo check -p kernel --target aarch64-unknown-none

build target="x86_64":
    nu scripts/build.nu {{target}}

run-x86_64:
    nu scripts/run.nu x86_64

run-aarch64:
    nu scripts/run.nu aarch64

test-boot-x86_64:
    nu scripts/test-boot.nu x86_64

test-boot-aarch64:
    nu scripts/test-boot.nu aarch64
