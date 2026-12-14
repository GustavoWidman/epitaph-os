//! Writes of `PIPE_BUF` bytes are atomic: four children write records of
//! `PIPE_BUF` bytes filled with their own byte into one pipe at once, and every
//! record comes out of it whole.

use cases::fail;
use cases::sys;

const PIPE_BUF: usize = 4096;
const WRITERS: u8 = 4;
const RECORDS: usize = 128;

fn main() {
    let (read_end, write_end) = sys::pipe_pair();
    let children: Vec<_> = (0..WRITERS)
        .map(|writer| {
            sys::spawn(|| {
                // SAFETY: the child closes its copy of the read end.
                unsafe { sys::close(read_end) };
                let record = [b'a' + writer; PIPE_BUF];
                for _ in 0..RECORDS {
                    // SAFETY: `record` is valid for its length.
                    let n = unsafe { sys::write(write_end, record.as_ptr().cast(), PIPE_BUF) };
                    if n != PIPE_BUF as isize {
                        eprintln!("a write of {PIPE_BUF} bytes returned {n}");
                        return 1;
                    }
                }
                0
            })
        })
        .collect();
    // SAFETY: the parent closes its copy of the write end.
    unsafe { sys::close(write_end) };

    let got = sys::read_to_end(read_end)
        .unwrap_or_else(|err| fail(format!("read from the pipe failed: {err}")));
    for child in children {
        let status = sys::wait(child);
        if sys::exit_code(status) != Some(0) {
            fail(format!("writer child ended with wait status {status:#x}"));
        }
    }
    let expected = WRITERS as usize * RECORDS * PIPE_BUF;
    if got.len() != expected {
        fail(format!("read {} bytes, expected {expected}", got.len()));
    }
    let mut counts = [0usize; WRITERS as usize];
    for (index, record) in got.chunks(PIPE_BUF).enumerate() {
        let first = record[0];
        if !(b'a'..b'a' + WRITERS).contains(&first) || record.iter().any(|&b| b != first) {
            fail(format!(
                "record {index} mixes bytes of several writers: a write of PIPE_BUF bytes was split"
            ));
        }
        counts[(first - b'a') as usize] += 1;
    }
    if counts.iter().any(|&count| count != RECORDS) {
        fail(format!(
            "records per writer are {counts:?}, expected {RECORDS} each"
        ));
    }
}
