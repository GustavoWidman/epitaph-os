//! Where a translator goes in memory, for the build scripts of programs that are
//! one.

/// Has each of `programs` go where the kernel puts a translator.
///
/// Programs for x86-64 load anywhere, so that the kernel can put one in the
/// part of the address space that translators have. Those for aarch64 say
/// where they go. The C library asks whether there is a dynamic section, in
/// a way that reaches 4 GiB and not address 0, but only uses it if a
/// program header has one.
pub fn place(programs: &[&str]) {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        let base = "0x7f1000000000";
        for argument in [
            format!("--image-base={base}"),
            format!("--defsym=_DYNAMIC={base}"),
        ] {
            for program in programs {
                println!("cargo:rustc-link-arg-bin={program}={argument}");
            }
        }
    }
}
