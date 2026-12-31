//! Where the updates are in an initramfs.

use cpio::{Device, Entry, FileType, Writer};
use microcode::{amd, file, intel};

fn archive(files: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new());
    for &(name, data) in files {
        let entry = Entry {
            name,
            file_type: FileType::Regular,
            permissions: 0o644,
            ino: 1,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            dev: Device::default(),
            rdev: Device::default(),
            data,
        };
        writer.append(&entry).unwrap();
    }
    writer.finish().unwrap()
}

#[test]
fn a_file_is_found_in_any_archive() {
    let mut initramfs = archive(&[(amd::NAME, b"amd")]);
    initramfs.resize(1024, 0);
    initramfs.extend(archive(&[(intel::NAME, b"intel")]));
    initramfs.extend(archive(&[(b"init", b"program")]));
    assert_eq!(file(&initramfs, amd::NAME), Some(&b"amd"[..]));
    assert_eq!(file(&initramfs, intel::NAME), Some(&b"intel"[..]));
    assert_eq!(file(&initramfs, b"kernel"), None);
    assert_eq!(file(b"", amd::NAME), None);
    assert_eq!(file(b"rubbish", amd::NAME), None);
}
