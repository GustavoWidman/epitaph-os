//! Each link under /tests starts a fresh process. Dispatch on the link's
//! name, leaving the arguments and exit status to the program.

use std::path::Path;
use std::process::ExitCode;

include!(concat!(env!("OUT_DIR"), "/dispatch.generated.rs"));

fn main() -> ExitCode {
    let path = std::env::args_os().next().expect("missing argv[0]");
    let name = Path::new(&path).file_name().and_then(|s| s.to_str());
    dispatch(name.expect("missing test name"))
}
