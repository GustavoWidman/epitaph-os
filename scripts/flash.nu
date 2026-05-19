#!/usr/bin/env nu

def main [target: string, destination: string, --force] {
    validate-target $target
    let force_args = if $force { [--force] } else { [] }
    cargo run -p xtask -- flash $target $destination ...$force_args
}

def validate-target [target: string] {
    if not ($target in [x86_64 aarch64]) {
        error make { msg: $"unsupported target: ($target); use x86_64 or aarch64" }
    }
}
