use std::fs;

use cases::fail;

fn main() {
    let path = format!("/tmp/tmp_file.{}", std::process::id());
    let data = b"written under /tmp\n";
    if let Err(err) = fs::write(&path, data) {
        fail(format!("could not write {path}: {err}"));
    }
    match fs::read(&path) {
        Ok(read) if read == data => {}
        Ok(read) => fail(format!(
            "{path} reads back as {:?}",
            String::from_utf8_lossy(&read)
        )),
        Err(err) => fail(format!("could not read {path}: {err}")),
    }
    if let Err(err) = fs::remove_file(&path) {
        fail(format!("could not remove {path}: {err}"));
    }
    if fs::metadata(&path).is_ok() {
        fail(format!("{path} still exists after removal"));
    }
}
