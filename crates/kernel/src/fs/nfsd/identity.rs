//! As whom a request is carried out.

use alloc::{sync::Arc, vec::Vec};

use cred::{CapSet, Cred};
use nfs::rpc::Caller;
use nfsd::{export::flag, Outcome, Status};

/// What somebody may do with files who says that they are `caller`, with the
/// flags of an export and whom it takes for nobody. The groups of the user are
/// `known` if this machine knows them better than the client.
pub fn of(
    caller: Option<&Caller>,
    known: Option<&Arc<[u32]>>,
    flags: u32,
    anonymous: (u32, u32),
) -> Outcome<Arc<Cred>> {
    let squashes_all = flags & flag::SQUASHES_ALL != 0;
    let Some(caller) = caller.filter(|_| !squashes_all) else {
        return Ok(Arc::new(with(anonymous, Arc::default())));
    };
    let squashes_root = flags & flag::SQUASHES_ROOT != 0;
    let shown = |id: u32, nobody: u32| match id {
        0 if squashes_root => nobody,
        u32::MAX => nobody,
        id => id,
    };
    let groups = match known {
        Some(known) if !squashes_root || !known.contains(&0) => known.clone(),
        _ => {
            let from = known.map_or(caller.groups(), |known| known);
            let mut groups = Vec::new();
            groups
                .try_reserve_exact(from.len())
                .map_err(|_| Status::DELAY)?;
            groups.extend(from.iter().map(|&group| shown(group, anonymous.1)));
            groups.sort_unstable();
            Arc::from(groups)
        }
    };
    let user = shown(caller.uid, anonymous.0);
    let group = shown(caller.gid, anonymous.1);
    Ok(Arc::new(with((user, group), groups)))
}

/// Somebody with these numbers. User 0 may do everything with files, and
/// nothing else.
fn with((user, group): (u32, u32), groups: Arc<[u32]>) -> Cred {
    let may = match user {
        0 => CapSet::FILESYSTEM,
        _ => CapSet::EMPTY,
    };
    Cred {
        groups,
        permitted: may,
        effective: may,
        ..Cred::user(user, group)
    }
}
