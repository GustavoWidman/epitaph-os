use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").expect("missing target arch");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("missing manifest dir"));
    let linker_script = manifest_dir
        .join("..")
        .join("..")
        .join("targets")
        .join(format!("{target_arch}-kernel.ld"));

    println!("cargo:rerun-if-changed={}", linker_script.display());

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo:rustc-link-arg-bin=kernel=-nostdlib");
        println!("cargo:rustc-link-arg-bin=kernel=-static");
        println!("cargo:rustc-link-arg-bin=kernel=--build-id=sha1");
        println!(
            "cargo:rustc-link-arg-bin=kernel=-T{}",
            linker_script.display()
        );

        if target_arch == "x86_64" {
            println!("cargo:rustc-link-arg-bin=kernel=--no-dynamic-linker");
            println!("cargo:rustc-link-arg-bin=kernel=--no-pie");
        }
    }
}
