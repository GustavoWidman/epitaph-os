//! Invoked via setpriv at boot, and by a User= service for deferred work.
use std::io;
use std::path::PathBuf;

fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let plan = args
        .next()
        .ok_or_else(|| io::Error::other("missing home plan"))?;
    activation::home::activate(&plan, args.next().as_deref())
}
