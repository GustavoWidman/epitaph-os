//! Linux's sg_io_hdr on the two 64-bit ABIs. The header is copied once.
//! Only the bounded, read-only commands understood here reach the port.

use super::Drive;
use crate::{
    block::BlockDevice,
    process,
    uaccess::{copy_from_user, copy_to_user, read, write},
};
use abi::{sg::*, Errno};
use ata::{
    fis::Command,
    sat::{self, Query},
};
use cred::Capability;

impl Drive {
    pub(super) fn refresh_medium(&self, device: &BlockDevice) -> bool {
        let Some(media) = &self.medium else {
            return false;
        };
        self.exclusive(|port| {
            let ready = port
                .admin(Command::packet(false), Some(scsi::test_unit_ready()), 0)
                .is_ok();
            if ready && device.sectors() != 0 {
                return Ok(false);
            }
            let sectors = port.capacity()?;
            if sectors == 0 && device.sectors() == 0 {
                return Ok(false);
            }
            device.cache.invalidate();
            media.replace(sectors, 2048, true);
            Ok(true)
        })
        .unwrap_or(false)
    }

    pub(super) fn control(&self, device: &BlockDevice, cmd: u32, arg: u64) -> Result<u64, Errno> {
        let id = self.port().disk.get().unwrap();
        match cmd {
            SG_GET_VERSION_NUM => write(arg, &30536i32)?,
            SG_IO => self.sg(arg)?,
            HDIO_GET_IDENTITY if device.partition.is_none() => {
                let (mut data, _) = self
                    .exclusive(|port| port.admin(Command::identify(id.packet), None, 512))
                    .map_err(|_| Errno::EIO)?;
                for field in [20..40, 46..54, 54..94] {
                    for pair in data[field].as_chunks_mut::<2>().0 {
                        pair.swap(0, 1);
                    }
                }
                copy_to_user(arg, &data)?;
            }
            HDIO_DRIVE_CMD if !id.packet => {
                process::require(Capability::SysRawio)?;
                let mut header = [0; 4];
                copy_from_user(arg, &mut header)?;
                if header != [ata::command::IDENTIFY, 0, 0, 1] {
                    return Err(Errno::EINVAL);
                }
                let (page, _) = self
                    .exclusive(|port| port.admin(Command::identify(false), None, 512))
                    .map_err(|_| Errno::EIO)?;
                copy_to_user(arg, &[0x50, 0, 1, 1])?;
                copy_to_user(arg.checked_add(4).ok_or(Errno::EFAULT)?, &page)?;
            }
            CDROM_DRIVE_STATUS if id.packet => {
                self.refresh_medium(device);
                return Ok(if device.sectors() == 0 {
                    CDS_NO_DISC
                } else {
                    CDS_DISC_OK
                });
            }
            CDROM_MEDIA_CHANGED if id.packet => return Ok(self.refresh_medium(device).into()),
            CDROMEJECT if id.packet => {
                let users = device.disk.users.lock();
                if users.count > 1 {
                    return Err(Errno::EBUSY);
                }
                let mut cdb = [0; 16];
                cdb[0] = sat::START_STOP_UNIT;
                cdb[4] = 2;
                self.exclusive(|port| {
                    port.admin(Command::packet(false), Some(cdb), 0)?;
                    device.cache.invalidate();
                    self.medium.as_ref().unwrap().replace(0, 2048, true);
                    Ok(())
                })
                .map_err(|_| Errno::EIO)?;
            }
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }

    fn sg(&self, arg: u64) -> Result<(), Errno> {
        let mut header: SgIoHdr = read(arg)?;
        let len = header.dxfer_len as usize;
        if header.interface_id != i32::from(b'S')
            || header.iovec_count != 0
            || !matches!(header.cmd_len, 6 | 12 | 16)
            || !(header.dxfer_direction == SG_DXFER_FROM_DEV
                || header.dxfer_direction == SG_DXFER_NONE && len == 0)
            || len > i32::MAX as usize
        {
            return Err(Errno::EINVAL);
        }
        let mut bytes = [0u8; 16];
        let cdb = &mut bytes[..usize::from(header.cmd_len)];
        copy_from_user(header.cmdp, cdb)?;
        header.status = 0;
        header.masked_status = 0;
        header.msg_status = 0;
        header.sb_len_wr = 0;
        header.host_status = 0;
        header.driver_status = 0;
        header.duration = 0;
        header.info = 0;
        header.tail = 0;
        let id = self.port().disk.get().unwrap();
        let transferred =
            if cdb[0] == sat::INQUIRY && cdb.len() == 6 && cdb[1] & 1 == 0 && cdb[2] == 0 {
                let n = len
                    .min(36)
                    .min(usize::from(u16::from_be_bytes([cdb[3], cdb[4]])));
                copy_to_user(header.dxferp, &id.inquiry()[..n])?;
                n
            } else {
                process::require(Capability::SysRawio)?;
                let query = Query::parse(cdb)
                    .filter(|_| !id.packet)
                    .ok_or(Errno::EINVAL)?;
                let size = if query == Query::Smart(sat::RETURN_STATUS) {
                    0
                } else {
                    512
                };
                let (page, result) = self
                    .exclusive(|port| port.admin(query.command(), None, size))
                    .map_err(|_| Errno::EIO)?;
                let n = len.min(size as usize);
                if n != 0 {
                    copy_to_user(header.dxferp, &page[..n])?;
                }
                if cdb[2] & sat::CK_COND != 0 {
                    let reply = sat::sense(&result);
                    let used = reply.len().min(usize::from(header.mx_sb_len));
                    if used != 0 {
                        copy_to_user(header.sbp, &reply[..used])?;
                    }
                    header.status = CHECK_CONDITION << 1;
                    header.masked_status = CHECK_CONDITION;
                    header.sb_len_wr = used as u8;
                    header.driver_status = DRIVER_SENSE;
                    header.info = SG_INFO_CHECK;
                }
                n
            };
        header.resid = (len - transferred) as i32;
        write(arg, &header)
    }
}
