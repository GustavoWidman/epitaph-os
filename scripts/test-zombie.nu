#!/usr/bin/env nu

def main [target: string] {
    validate-target $target
    cargo run -p xtask -- test-zombie $target
}

def validate-target [target: string] {
    if not ($target in [x86_64 aarch64]) {
        error make { msg: $"unsupported target: ($target); use x86_64 or aarch64" }
    }
}
