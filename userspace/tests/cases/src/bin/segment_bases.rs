// standalone: Executes itself through /proc/self/exe.
//! The base of GS, which a program on x86_64 sets with `arch_prctl` to reach
//! data of its own through that segment, as the sandbox of WebAssembly in
//! Firefox does. It is the thread's: a child starts with it, a new program does
//! not, and a tracer sees and sets it. Only x86_64 has it.

#[cfg(target_arch = "x86_64")]
#[path = "segment_bases/x86_64.rs"]
mod arch;

fn main() {
    #[cfg(target_arch = "x86_64")]
    arch::run();
}
