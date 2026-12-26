mod translators;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=translators.rs");
    translators::place(&["translated_program", "translator_limits"]);
}
