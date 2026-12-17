//! Bulk-only transport. A failed SCSI command needs REQUEST SENSE.
//! A phase error or an invalid wrapper instead needs transport reset.

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    /// The command succeeded with this many bytes of data.
    Passed(u32),
    /// The device has sense data for this command, which moved this many
    /// bytes.
    Failed(u32),
    /// The command and status wrappers are out of sync.
    Reset,
}

/// Builds a command wrapper for logical unit `lun` and `len` data bytes.
/// The device echoes `tag` in its status wrapper.
pub fn wrapper(tag: u32, lun: u8, input: bool, len: u32, cdb: &[u8; 16]) -> [u8; 31] {
    let mut bytes = [0; 31];
    bytes[..4].copy_from_slice(b"USBC");
    bytes[4..8].copy_from_slice(&tag.to_le_bytes());
    bytes[8..12].copy_from_slice(&len.to_le_bytes());
    bytes[12] = if input { 128 } else { 0 };
    bytes[13] = lun & 15;
    bytes[14] = match cdb[0] >> 5 {
        0 => 6,
        1 | 2 => 10,
        5 => 12,
        _ => 16,
    };
    bytes[15..].copy_from_slice(cdb);
    bytes
}

/// Checks the signature, tag and residue against the requested byte count.
pub fn status(bytes: &[u8], tag: u32, len: u32) -> Status {
    decode(bytes, tag, len, false)
}

fn decode(bytes: &[u8], tag: u32, len: u32, ignore: bool) -> Status {
    if bytes.len() != 13 || &bytes[..4] != b"USBS" || bytes[4..8] != tag.to_le_bytes() {
        return Status::Reset;
    }
    let residue = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    match bytes[12] {
        0 if ignore => Status::Passed(len),
        0 if residue <= len => Status::Passed(len - residue),
        1 if ignore => Status::Failed(len),
        1 => Status::Failed(len.saturating_sub(residue)),
        _ => Status::Reset,
    }
}

/// Some bridges always report a residue, even on a full fixed-size reply.
/// Learn that quirk once per transport, never from a short USB transfer.
#[derive(Default)]
pub struct Residue {
    ignore: bool,
}

impl Residue {
    /// Checks a reply against both the requested and transferred byte counts.
    pub fn check(
        &mut self,
        bytes: &[u8],
        tag: u32,
        command: scsi::Cdb,
        requested: u32,
        actual: u32,
    ) -> Status {
        let probe = (command == scsi::inquiry(36) && requested == 36)
            || (command == scsi::read_capacity_10() && requested == 8)
            || (command == scsi::read_capacity_16(32) && requested == 32);
        if actual == requested
            && probe
            && matches!(decode(bytes, tag, requested, true), Status::Passed(_))
            && bytes[8..12] != [0; 4]
        {
            self.ignore = true;
        }
        match decode(bytes, tag, requested, self.ignore) {
            Status::Passed(count) => Status::Passed(count.min(actual)),
            Status::Failed(count) => Status::Failed(count.min(actual)),
            other => other,
        }
    }
}

/// A disk needs SYNCHRONIZE CACHE only if it reports a volatile write cache.
pub fn needs_flush(page: Option<scsi::Caching>) -> bool {
    page.and_then(|mode| mode.write_cache) == Some(true)
}

/// Some disks reject even a flush of a clean cache. An illegal request
/// ends that flush successfully, but a deferred write error must surface.
/// A failure that the device then has no reason for stays a failure.
pub fn outcome(command: scsi::Cdb, sense: &[u8]) -> scsi::Outcome {
    const CHECK_CONDITION: u8 = 2;
    match scsi::outcome(CHECK_CONDITION, sense) {
        scsi::Outcome::Unsupported if command == scsi::synchronize_cache() => scsi::Outcome::Done,
        scsi::Outcome::Done
            if scsi::sense(sense).is_some_and(|sense| sense.key == scsi::KEY_NO_SENSE) =>
        {
            scsi::Outcome::Retry
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn phase_and_identity() {
        let mut cdb = [0; 16];
        cdb[0] = 0x28;
        let cmd = wrapper(4, 1, true, 512, &cdb);
        assert_eq!(cmd[..15], *b"USBC\x04\0\0\0\0\x02\0\0\x80\x01\x0a");
        let mut bytes = *b"USBS\x04\0\0\0\x01\0\0\0\0";
        assert_eq!(status(&bytes, 4, 512), Status::Passed(511));
        assert_eq!(status(&bytes, 4, 0), Status::Reset);
        assert_eq!(status(&bytes, 3, 512), Status::Reset);
        for n in 0..13 {
            assert_eq!(status(&bytes[..n], 4, 512), Status::Reset);
        }
        bytes[12] = 1;
        assert_eq!(status(&bytes, 4, 512), Status::Failed(511));
        assert_eq!(status(&bytes, 4, 0), Status::Failed(0));
        bytes[12] = 2;
        assert_eq!(status(&bytes, 4, 512), Status::Reset);
    }

    #[test]
    fn cache_and_flush() {
        let mut page = [0, 9, 0, 0, 0, 0, 0, 0, 8, 1, 4];
        assert!(needs_flush(scsi::caching(&page)));
        page[10] = 0;
        assert!(!needs_flush(scsi::caching(&page)));
        assert!(!needs_flush(scsi::caching(&page[..8])));
        assert!(!needs_flush(None));
        let short = [8, 0, 0x80, 2, 0, 0, 8, 1, 4];
        assert!(needs_flush(scsi::caching_6(&short)));
        assert!(scsi::caching_6(&short).unwrap().write_protected);
        for len in 0..short.len() {
            assert!(!needs_flush(scsi::caching_6(&short[..len])));
        }
        let illegal = [0x72, 5, 0x20, 0];
        assert_eq!(
            outcome(scsi::synchronize_cache(), &illegal),
            scsi::Outcome::Done
        );
        assert_eq!(
            outcome(scsi::test_unit_ready(), &illegal),
            scsi::Outcome::Unsupported
        );
        assert_eq!(
            outcome(scsi::synchronize_cache(), &[0x73, 5]),
            scsi::Outcome::LostWrite
        );
        assert_eq!(
            outcome(scsi::synchronize_cache(), &[0x72, 3]),
            scsi::Outcome::Failed
        );
        let read = scsi::read(scsi::Addressing::Ten, 0, 1);
        assert_eq!(outcome(read, &[0x72, 1]), scsi::Outcome::Done);
        assert_eq!(outcome(read, &[0x72, 0]), scsi::Outcome::Retry);
    }

    #[test]
    fn residue_requires_a_whole_successful_probe() {
        let mut residue = Residue::default();
        let mut reply = *b"USBS\x04\0\0\0\x08\0\0\0\0";
        let inquiry = scsi::inquiry(36);
        assert_eq!(
            residue.check(&reply, 4, inquiry, 36, 35),
            Status::Passed(28)
        );
        assert_eq!(residue.check(&reply, 3, inquiry, 36, 36), Status::Reset);
        reply[12] = 1;
        assert_eq!(
            residue.check(&reply, 4, inquiry, 36, 20),
            Status::Failed(20)
        );
        reply[12] = 0;
        let read = scsi::read(scsi::Addressing::Ten, 0, 1);
        assert_eq!(
            residue.check(&reply, 4, read, 512, 512),
            Status::Passed(504)
        );
        for (command, len) in [
            (inquiry, 36),
            (scsi::read_capacity_10(), 8),
            (scsi::read_capacity_16(32), 32),
        ] {
            let mut residue = Residue::default();
            assert_eq!(
                residue.check(&reply, 4, command, len, len),
                Status::Passed(len)
            );
            assert_eq!(
                residue.check(&reply, 4, read, 512, 510),
                Status::Passed(510)
            );
        }
    }
}
