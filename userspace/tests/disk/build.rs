#[path = "../cases/translators.rs"]
mod translators;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../cases/translators.rs");
    translators::place(&["opened_stay"]);
}
