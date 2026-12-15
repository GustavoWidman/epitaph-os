fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // Firmware tries the address an image is linked for first, unless it is
    // in the first MiB, and EDK2 prints an error when no memory is there. The
    // default is at 5 GiB, past the end of a small machine.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("uefi") {
        println!("cargo::rustc-link-arg-bins=/base:0x10000");
    }
}
