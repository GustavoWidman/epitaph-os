//! Invoked via setpriv at boot, and by a User= service for deferred work.
use std::io;
use std::path::{Path, PathBuf};

fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let plan = args
        .next()
        .ok_or_else(|| io::Error::other("missing home plan"))?;
    let next = args.next();
    if next.as_deref() == Some(Path::new("--step")) {
        let step = args
            .next()
            .and_then(|step| step.into_os_string().into_string().ok());
        let step = step.ok_or_else(|| io::Error::other("missing step"))?;
        return activation::home::step(&plan, &step, args.next().as_deref());
    }
    activation::home::activate(&plan, next.as_deref())
}
