//! Namespace identifiers survive a change of membership while a file pins them.
use cases::namespaces::{listns, CLONE_NEWUSER as USER, CLONE_NEWUTS as UTS};
use cases::raw::{call, Sys, E2BIG, EFAULT, EINVAL, ENOENT, EOPNOTSUPP, EOVERFLOW};
use std::{fs::File, os::fd::AsRawFd};

fn id(file: &File) -> u64 {
    let mut id = 0u64;
    call(
        Sys::ioctl,
        [file.as_raw_fd() as u64, 0x8008_b70d, &raw mut id as u64],
    )
    .unwrap();
    id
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
    assert_eq!(listns(0, 1, 0, 1), Err(EOPNOTSUPP));
    assert_eq!(listns(0, 0, 2, 1), Err(EINVAL));
    assert_eq!(listns(u64::MAX, 0, 0, 1), Err(ENOENT));
    let before = File::open("/proc/self/ns/uts").unwrap();
    let old = id(&before);
    let user = id(&File::open("/proc/self/ns/user").unwrap());
    assert_eq!(listns(0, UTS, user, 64), listns(0, UTS, u64::MAX, 64));
    call(Sys::unshare, [UTS]).unwrap();
    let new = id(&File::open("/proc/self/ns/uts").unwrap());
    assert!(new > old);
    let both = listns(0, USER | UTS, 0, 64).unwrap();
    assert!(both.windows(2).all(|pair| pair[0] < pair[1]));
    assert!([user, old, new].iter().all(|id| both.contains(id)));
    assert_eq!(listns(old, UTS, user, 1).unwrap(), vec![new]);
    assert_eq!(listns(new, UTS, 0, 1), Err(ENOENT));
    cases::identity::isolated(|| {
        call(Sys::unshare, [USER | UTS]).unwrap();
        let nested = id(&File::open("/proc/self/ns/user").unwrap());
        let local = id(&File::open("/proc/self/ns/uts").unwrap());
        assert_eq!(listns(0, UTS, nested, 8).unwrap(), vec![local]);
        assert_eq!(listns(0, UTS, u64::MAX, 8).unwrap(), vec![local]);
        assert!(listns(0, UTS, user, 8).unwrap().is_empty());
        assert_eq!(listns(0, USER, user, 8).unwrap(), vec![nested]);
        assert_eq!(listns(local, UTS, nested, 8), Err(ENOENT));
    });
    cases::identity::become_user(1000, 1000, &[]);
    assert_eq!(listns(0, UTS, 0, 64).unwrap(), vec![new]);
    assert_eq!(listns(0, UTS, user, 64).unwrap(), vec![new]);
}
