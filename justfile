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

image target="x86_64":
    nu scripts/image.nu {{target}}

flash target destination:
    nu scripts/flash.nu {{target}} {{destination}}

flash-force target destination:
    nu scripts/flash.nu {{target}} {{destination}} --force

image-x86_64:
    nu scripts/image.nu x86_64

image-aarch64:
    nu scripts/image.nu aarch64

run-x86_64:
    nu scripts/run.nu x86_64

run-aarch64:
    nu scripts/run.nu aarch64

test-boot-x86_64:
    nu scripts/test-boot.nu x86_64

test-boot-aarch64:
    nu scripts/test-boot.nu aarch64

test-exception-x86_64:
    cargo xtask test-exception x86_64

test-zombie-x86_64:
    nu scripts/test-zombie.nu x86_64

e2e:
    behave e2e/behave/features
