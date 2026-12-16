//! Shared by xtask, which selects Cargo targets, and the dispatcher build.

pub fn required(source: &str) -> bool {
    // A constructor or an exported symbol can affect a different test
    // before main. A match in a comment only costs an extra executable.
    source.starts_with("// standalone:")
        || [
            "no_mangle",
            "export_name",
            "link_section",
            "global_asm",
            "global_allocator",
            "native!",
            "epitaph::native",
            "#[ctor",
            "#[dtor",
        ]
        .iter()
        .any(|word| source.contains(word))
}

#[cfg(test)]
mod tests {
    use super::required;

    #[test]
    fn process_local_statics_can_share_an_executable() {
        assert!(!required("static VALUE: u32 = 7;\nfn main() {}"));
        for source in [
            "// standalone: Executes itself.\nfn main() {}",
            "epitaph::native!();",
            "#[unsafe(no_mangle)] pub static VALUE: u32 = 7;",
            "#[export_name = \"start\"] fn enter() {}",
            "#[used]\n#[link_section = \".init_array\"] static INIT: fn() = init;",
            "core::arch::global_asm!(\".global start\");",
        ] {
            assert!(required(source), "{source}");
        }
    }
}
