//! The extended attributes of servers' files, and the access control lists
//! among them.
//!
//! A server that does not say that it knows lists is only carried what
//! programs set and ask: it may go by them itself. For one that does, the
//! kernel does.

use alloc::{sync::Arc, vec::Vec};

use ::fuse::{
    answer::{self, STATX_BASIC_STATS},
    proto::{flags, Opcode, SetxattrIn, SETXATTR_ACL_KILL_SGID},
    request::Request,
};
use abi::Errno;
use cred::{Cred, FILE_CAPS_XATTR};
use vfs::{Access, Acl, AclKind, Inode, PAGE_SIZE};

use super::{connection::Body, node::Node};
use crate::mm::asked;

type Result<T> = core::result::Result<T, Errno>;

/// The most that a value may have, and all names together.
const LONGEST: usize = 64 << 10;

fn copy(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut copy = asked::room(bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

impl Node {
    /// The value of the attribute `name`, of up to `room` bytes.
    fn ask_value(&self, name: &[u8], room: usize) -> Result<Vec<u8>> {
        self.check()?;
        self.connection.session()?;
        let request = Request::getxattr(self.id, name, room)?;
        copy(&self.connection.ask(request)?)
    }

    pub fn value(&self, name: &[u8]) -> Result<Vec<u8>> {
        self.ask_value(name, LONGEST)
    }

    /// The names of all attributes, each ended by a zero.
    pub fn value_names(&self) -> Result<Vec<u8>> {
        self.check()?;
        if !self.connection.allows_caller() {
            return Err(Errno::EACCES);
        }
        let answer = self.connection.ask(Request::listxattr(self.id, LONGEST))?;
        copy(answer::xattr_names(&answer)?)
    }

    /// Sets the attribute `name`, as `set` says beside the size.
    fn send_value(&self, name: &[u8], value: &[u8], set: SetxattrIn) -> Result<()> {
        self.check()?;
        let connection = &self.connection;
        let set = SetxattrIn {
            size: value.len() as u32,
            ..set
        };
        let request = Request::setxattr(connection.session()?, self.id, name, set)?;
        connection.ask_with(request, Body::copy(value)?, None)?;
        self.value_changed(name);
        Ok(())
    }

    pub fn set_value(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        let set = SetxattrIn {
            flags,
            ..SetxattrIn::default()
        };
        self.send_value(name, value, set)
    }

    pub fn remove_value(&self, name: &[u8]) -> Result<()> {
        self.check()?;
        self.connection.ask(Request::removexattr(self.id, name)?)?;
        self.value_changed(name);
        Ok(())
    }

    fn value_changed(&self, name: &[u8]) {
        if name == FILE_CAPS_XATTR {
            self.set_has_caps(None);
        }
        self.status_changed();
    }

    /// Whether the file has capabilities. Asked at every write, so the server
    /// is asked only if nothing is known.
    pub fn has_caps(&self) -> bool {
        if let Some(has_caps) = self.knows_caps() {
            return has_caps;
        }
        let asked_at = self.connection.last_change();
        let has_caps = match self.ask_value(FILE_CAPS_XATTR, 0) {
            Ok(size) => answer::xattr_size(&size).is_ok_and(|size| size > 0),
            Err(Errno::ENODATA | Errno::EOPNOTSUPP) => false,
            // Asked again the next time.
            Err(_) => return false,
        };
        if self.is_as_of(asked_at) {
            self.set_has_caps(Some(has_caps));
        }
        has_caps
    }

    /// The list of `kind`, with the ids that all the kernel uses.
    pub fn list(&self, kind: AclKind) -> Result<Option<Arc<Acl>>> {
        let value = match self.ask_value(kind.xattr(), PAGE_SIZE) {
            Err(Errno::ENODATA) => return Ok(None),
            Err(Errno::EOPNOTSUPP) if self.connection.lacks(Opcode::Getxattr) => return Ok(None),
            Err(Errno::ERANGE) => return Err(Errno::E2BIG),
            value => value?,
        };
        if value.is_empty() {
            return Ok(None);
        }
        let Some(acl) = Acl::from_xattr(&value)? else {
            return Ok(None);
        };
        let owner = &self.connection.owner;
        let acl = acl.renamed(|kind, id| owner.global(kind, id));
        Ok(Some(Arc::new(acl.ok_or(Errno::EINVAL)?)))
    }

    /// The access list, which is remembered as long as the other attributes.
    fn rights(&self) -> Result<Option<Arc<Acl>>> {
        if let Some(known) = self.known_rights() {
            return Ok(known);
        }
        let asked_at = self.connection.last_change();
        let acl = self.list(AclKind::Access)?;
        if self.is_as_of(asked_at) {
            self.set_rights(acl.clone());
        }
        Ok(acl)
    }

    /// Whether the permission bits, and the access list if the server knows
    /// those, let `cred` use the file in the ways `access` says.
    pub fn permits(&self, cred: &Cred, access: Access) -> Result<()> {
        let meta = self.metadata();
        let may_have_list = self.connection.has(flags::POSIX_ACL)
            && cred.fsuid != meta.uid
            && meta.perm & 0o070 != 0;
        if may_have_list {
            if let Some(acl) = self.rights()? {
                return match acl.allows(cred, meta.gid, access.rights(), |_, id| Some(id)) {
                    true => Ok(()),
                    false => meta.overridden(cred, access),
                };
            }
        }
        meta.permits(cred, access)
    }

    pub fn set_list(
        &self,
        kind: AclKind,
        acl: Option<Arc<Acl>>,
        keeps_group_id: bool,
    ) -> Result<()> {
        let connection = &self.connection;
        let knows_lists = connection.has(flags::POSIX_ACL);
        let changed = match acl {
            None => self.remove_value(kind.xattr()),
            Some(acl) => {
                let value = acl.to_xattr(|kind, id| connection.owner.local(kind, id));
                if value.len() > PAGE_SIZE {
                    return Err(Errno::E2BIG);
                }
                let takes_group_id = knows_lists && !keeps_group_id;
                let set = SetxattrIn {
                    setxattr_flags: if takes_group_id {
                        SETXATTR_ACL_KILL_SGID
                    } else {
                        0
                    },
                    ..SetxattrIn::default()
                };
                self.send_value(kind.xattr(), &value, set)
            }
        };
        if knows_lists {
            // The server makes the permission bits go with the list.
            self.invalidate(STATX_BASIC_STATS);
            self.forget_rights();
        }
        changed
    }
}
