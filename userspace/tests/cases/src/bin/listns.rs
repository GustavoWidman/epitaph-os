//! Namespace identifiers survive a change of membership while a file pins them.
use cases::raw::{call, Sys, E2BIG, EFAULT, EINVAL, ENOENT, EOPNOTSUPP, EOVERFLOW};
use std::{fs::File, os::fd::AsRawFd};

const UTS: u64 = 1 << 26;
const USER: u64 = 1 << 28;

fn id(file: &File) -> u64 {
    let mut id = 0u64;
    call(
        Sys::ioctl,
        [file.as_raw_fd() as u64, 0x8008_b70d, &raw mut id as u64],
    )
    .unwrap();
    id
}

fn list(after: u64, kind: u64, owner: u64, count: usize) -> Result<Vec<u64>, i32> {
    let request = [32, after, kind, owner];
    let mut ids = vec![0; count];
    let n = call(
        Sys::listns,
        [
            request.as_ptr() as u64,
            ids.as_mut_ptr() as u64,
            count as u64,
            0,
        ],
    )?;
    ids.truncate(n as usize);
    Ok(ids)
}

fn main() {
    let request = |size, tail, count, flags| {
        let req = [size, 0u64, 0, 0, tail];
        call(Sys::listns, [req.as_ptr() as u64, 0, count, flags])
    };
    assert_eq!(request(31, 0, 0, 0), Err(EINVAL));
    assert_eq!(request(32 | (1 << 32), 0, 0, 0), Err(EINVAL));
    assert_eq!(request(40, 1, 0, 0), Err(E2BIG));
    assert_eq!(request(4097, 0, 0, 0), Err(E2BIG));
    assert_eq!(request(32, 0, 0, 1), Err(EINVAL));
    assert_eq!(request(40, 0, 0, 0), Ok(0));
    assert_eq!(request(32, 0, 1, 0), Err(EFAULT));
    assert_eq!(request(32, 0, 1_000_001, 0), Err(EOVERFLOW));
    assert_eq!(list(0, 1, 0, 1), Err(EOPNOTSUPP));
    assert_eq!(list(0, 0, 2, 1), Err(EINVAL));
    assert_eq!(list(u64::MAX, 0, 0, 1), Err(ENOENT));
    let before = File::open("/proc/self/ns/uts").unwrap();
    let old = id(&before);
    let user = id(&File::open("/proc/self/ns/user").unwrap());
    assert_eq!(list(0, UTS, user, 64), list(0, UTS, u64::MAX, 64));
    call(Sys::unshare, [UTS]).unwrap();
    let new = id(&File::open("/proc/self/ns/uts").unwrap());
    assert!(new > old);
    let both = list(0, USER | UTS, 0, 64).unwrap();
    assert!(both.windows(2).all(|pair| pair[0] < pair[1]));
    assert!([user, old, new].iter().all(|id| both.contains(id)));
    assert_eq!(list(old, UTS, user, 1).unwrap(), vec![new]);
    assert_eq!(list(new, UTS, 0, 1), Err(ENOENT));
    cases::identity::isolated(|| {
        call(Sys::unshare, [USER | UTS]).unwrap();
        let nested = id(&File::open("/proc/self/ns/user").unwrap());
        let local = id(&File::open("/proc/self/ns/uts").unwrap());
        assert_eq!(list(0, UTS, nested, 8).unwrap(), vec![local]);
        assert_eq!(list(0, UTS, u64::MAX, 8).unwrap(), vec![local]);
        assert!(list(0, UTS, user, 8).unwrap().is_empty());
        assert_eq!(list(0, USER, user, 8).unwrap(), vec![nested]);
        assert_eq!(list(local, UTS, nested, 8), Err(ENOENT));
    });
    cases::identity::become_user(1000, 1000, &[]);
    assert_eq!(list(0, UTS, 0, 64).unwrap(), vec![new]);
    assert_eq!(list(0, UTS, user, 64).unwrap(), vec![new]);
}
