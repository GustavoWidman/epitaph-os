//! Several MiB through a pipe from a child to its parent, in writes of mixed
//! sizes, arrive complete and in order.

use cases::fail;
use cases::sys;

const TOTAL: usize = 4 << 20;
/// Write sizes the child cycles through: below, at and above a page and the
/// default 64 KiB pipe capacity.
const CHUNKS: [usize; 6] = [1, 4095, 4096, 4097, 65536, 200_000];

fn byte_at(offset: usize) -> u8 {
    (offset % 251) as u8
}

fn main() {
    let data: Vec<u8> = (0..TOTAL).map(byte_at).collect();
    let (read_end, write_end) = sys::pipe_pair();
    let child = sys::spawn(|| {
        // SAFETY: the child closes its copy of the read end.
        unsafe { sys::close(read_end) };
        let mut offset = 0;
        for size in CHUNKS.iter().cycle() {
            if offset == TOTAL {
                return 0;
            }
            let end = (offset + size).min(TOTAL);
            if let Err(err) = sys::write_all(write_end, &data[offset..end]) {
                eprintln!("child write at {offset} failed: {err}");
                return 1;
            }
            offset = end;
        }
        unreachable!()
    });
    // SAFETY: the parent closes its copy of the write end, so the read sees
    // end of file once the child exits.
    unsafe { sys::close(write_end) };

    let got = sys::read_to_end(read_end)
        .unwrap_or_else(|err| fail(format!("read from the pipe failed: {err}")));
    let status = sys::wait(child);
    if sys::exit_code(status) != Some(0) {
        fail(format!("writer child ended with wait status {status:#x}"));
    }
    if got.len() != TOTAL {
        fail(format!("read {} bytes, expected {TOTAL}", got.len()));
    }
    if let Some(offset) = got.iter().zip(&data).position(|(a, b)| a != b) {
        fail(format!(
            "byte {offset} is {}, expected {}",
            got[offset], data[offset]
        ));
    }
}
