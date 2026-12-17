//! Code that a program writes to a file runs as written once the file is
//! mapped for it, whatever the memory held before and the CPUs remember of
//! it. Programs count on that: no dynamic linker tells the CPU of the code
//! in the libraries that it maps.

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use crate::identity::{expect, must};
use crate::raw::{call, Sys};

const PAGE: usize = 4096;
const PAGES: usize = 16;
const ROUNDS: u32 = 400;
const PROT_READ_EXEC: u64 = 5;
const MAP_PRIVATE: u64 = 2;

/// A function at the start of each of the pages of `code` that returns `value`
/// plus the number of the page.
fn write_functions(code: &mut [u8], value: u32) {
    for (number, page) in code.chunks_mut(PAGE).enumerate() {
        let value = value + number as u32;
        #[cfg(target_arch = "x86_64")]
        {
            // mov eax, value; ret
            page[0] = 0xb8;
            page[1..5].copy_from_slice(&value.to_le_bytes());
            page[5] = 0xc3;
        }
        #[cfg(target_arch = "aarch64")]
        {
            // movz w0, low; movk w0, high, lsl #16; ret
            let words = [
                0x5280_0000 | (value & 0xffff) << 5,
                0x72a0_0000 | (value >> 16) << 5,
                0xd65f_03c0,
            ];
            for (place, word) in page.chunks_mut(4).zip(words) {
                place.copy_from_slice(&word.to_le_bytes());
            }
        }
    }
}

/// Maps `file`, calls the function in each page and takes it away again.
fn run(file: &File, value: u32, what: &str) {
    let length = (PAGES * PAGE) as u64;
    let descriptor = file.as_raw_fd() as u64;
    let arguments = [0, length, PROT_READ_EXEC, MAP_PRIVATE, descriptor, 0];
    let start = must(call(Sys::mmap, arguments), "mapping the code");
    for page in 0..PAGES {
        let address = start as usize + page * PAGE;
        // SAFETY: `write_functions` put a function of this kind there.
        let function: extern "C" fn() -> u32 = unsafe { std::mem::transmute(address) };
        expect(function(), value + page as u32, what);
    }
    must(call(Sys::munmap, [start, length]), "munmap");
}

/// Runs code out of the files that `new_file` makes.
pub fn test(new_file: impl Fn() -> File) {
    let mut code = vec![0; PAGES * PAGE];
    for round in 0..ROUNDS {
        let value = round * 0x1_0001;
        let file = new_file();
        write_functions(&mut code, value);
        must(file.write_all_at(&code, 0), "writing the code");
        run(&file, value, "the code of a new file");
        write_functions(&mut code, !value >> 1);
        must(file.write_all_at(&code, 0), "writing other code");
        run(&file, !value >> 1, "code written over other code");
    }
}
