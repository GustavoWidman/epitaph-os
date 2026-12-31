//! Admin commands of programs. Only those that read reach the controller, as
//! `nvme::query` knows them, and they write to the driver's own page, never to
//! the memory of a program.

use abi::{nvme::*, Errno};
use cred::Capability;
use nvme::Query;

use super::*;
use crate::{
    process,
    uaccess::{copy_to_user, read, write},
};

/// The bit of a status by which the controller says that the same command
/// would fail again, as Linux hands it to programs.
const DO_NOT_RETRY: u64 = 0x4000;

impl Namespace {
    pub(super) fn control(&self, cmd: u32, arg: u64) -> Result<u64, Errno> {
        match cmd {
            NVME_IOCTL_ID => Ok(self.id.into()),
            NVME_IOCTL_ADMIN_CMD => self.pass(arg),
            _ => Err(Errno::ENOTTY),
        }
    }

    /// Sends the command at `arg`. Returns the status if the controller
    /// refuses it. The command has the driver's own time limit, not the one
    /// that it asks for, as the controller is reset once that is over.
    fn pass(&self, arg: u64) -> Result<u64, Errno> {
        let mut asked: NvmePassthruCmd = read(arg)?;
        if asked.flags != 0 {
            return Err(Errno::EINVAL);
        }
        let words = [
            asked.cdw10,
            asked.cdw11,
            asked.cdw12,
            asked.cdw13,
            asked.cdw14,
            asked.cdw15,
        ];
        let query = Query::parse(asked.opcode, asked.nsid, words);
        if !query.is_some_and(|query| query.is_for_everyone()) {
            process::require(Capability::SysAdmin).map_err(|_| Errno::EACCES)?;
        }
        let is_plain =
            [asked.cdw2, asked.cdw3, asked.metadata_len] == [0; 3] && asked.metadata == 0;
        let query = query.filter(|_| is_plain).ok_or(Errno::EINVAL)?;

        let (done, page) = self.controller.answer(&query)?;
        if done.status == 0 {
            let len = query.len().min(asked.data_len as usize);
            copy_to_user(asked.addr, &page[..len])?;
        }
        asked.result = done.result;
        write(arg, &asked)?;
        Ok(match done.permanent {
            true => u64::from(done.status) | DO_NOT_RETRY,
            false => done.status.into(),
        })
    }
}

impl Controller {
    /// How `query` ended, and the page it wrote to. A controller that does not
    /// answer is reset, since it might still write to the page.
    pub(super) fn answer(&self, query: &Query) -> Result<(Completion, Box<[u8; 4096]>), Errno> {
        let mut admin = self.admin.lock();
        let is_dead = || {
            let mut queues = self.queues().iter();
            queues.any(|queue| queue.lock().state == State::Dead)
        };
        if self.is_shut_down.load(Ordering::Acquire) || is_dead() {
            return Err(Errno::EIO);
        }
        // The program sees nothing of the command before its own.
        admin.page.clear(0..admin.page.len());
        match self.ask(&mut admin, ADMIN_TIMEOUT, |page| query.command(page)) {
            Ok(done) => Ok((done, admin.page())),
            Err(why) => {
                log!(Warning, "Epitaph nvme{}: {why}; resetting", self.index);
                self.reset(&mut admin, &|_| false);
                Err(Errno::EIO)
            }
        }
    }
}
