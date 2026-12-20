//! Decrypts agenix's secrets for PID 1. See `activation::agenix::decrypt`.

fn main() {
    if let Err(error) = activation::agenix::decrypt::main(std::env::args_os().skip(1)) {
        eprintln!("agenix-decrypt: {error}");
        std::process::exit(1);
    }
}
