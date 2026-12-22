use ata::{
    fis::{Command, ErrorLog, Status},
    sat::Query,
    Blame, Identify,
};

fn set(page: &mut [u8], i: usize, value: u16) {
    page[2 * i..2 * i + 2].copy_from_slice(&value.to_le_bytes());
}

fn disk() -> [u8; 512] {
    let mut page = [0; 512];
    for (i, v) in [
        (0, 0x40),
        (75, 31),
        (76, 0x106),
        (83, 0x7400),
        (84, 0x4140),
        (85, 0x20),
        (87, 0x4000),
        (100, 0x6db0),
        (101, 0x7470),
        (105, 8),
        (106, 0x6003),
        (108, 0x5002),
        (109, 0x538e),
        (110, 0x4000),
        (111, 0xabcd),
        (169, 1),
        (209, 0x4001),
        (217, 1),
    ] {
        set(&mut page, i, v);
    }
    for (word, s) in [
        (10, "S3Z9NX0K"),
        (23, "RVT01B6Q"),
        (27, "Samsung SSD 860 EVO 1TB"),
    ] {
        for (i, b) in s.bytes().enumerate() {
            page[word * 2 + (i ^ 1)] = b;
        }
    }
    page
}

#[test]
fn ssd() {
    let d = Identify::parse(&disk()).unwrap();
    assert_eq!(d.model, "Samsung SSD 860 EVO 1TB");
    assert_eq!(d.serial, "S3Z9NX0K");
    assert_eq!(d.firmware, "RVT01B6Q");
    assert_eq!(d.wwn, Some(0x5002538e4000abcd));
    assert_eq!(d.sectors, 1_953_525_168);
    assert_eq!((d.logical, d.physical, d.alignment), (512, 4096, 3584));
    assert_eq!(d.rotation, Some(1));
    assert!(d.cache && d.lba48 && d.fua && d.flush_ext);
    assert_eq!(d.trim, 8);
    assert_eq!(d.queue_depth(0x40001f00), 32);
    assert_eq!(d.queue_depth(0x40000300), 4);
    assert_eq!(d.queue_depth(0), 0);
    assert_eq!(&d.inquiry()[8..32], b"ATA     Samsung SSD 860 ");
}

#[test]
fn packet_and_4kn() {
    let mut p = disk();
    for (i, v) in [(106, 0x5000), (117, 2048), (217, 7200), (75, 0)] {
        set(&mut p, i, v);
    }
    let d = Identify::parse(&p).unwrap();
    assert_eq!(
        (d.logical, d.physical, d.rotation, d.depth),
        (4096, 4096, Some(7200), 1)
    );
    set(&mut p, 0, 0x8580);
    let d = Identify::parse(&p).unwrap();
    assert!(d.packet);
    assert_eq!((d.logical, d.sectors, d.depth, d.trim), (2048, 0, 0, 0));
}

#[test]
fn hostile() {
    let mut p = disk();
    for len in 0..512 {
        assert!(Identify::parse(&p[..len]).is_err());
    }
    p[55] = 0xff;
    assert_eq!(Identify::parse(&p).unwrap().model, "amsung SSD 860 EVO 1TB");
    set(&mut p, 103, 0xffff);
    assert!(Identify::parse(&p).is_err());
    assert!(Identify::parse(&[0; 512]).is_err());
    assert!(Identify::parse(&[0xff; 512]).is_err());
    set(&mut p, 103, 0);
    set(&mut p, 106, 0x5000);
    set(&mut p, 118, 0xffff);
    assert!(Identify::parse(&p).is_err());
}

#[test]
fn tag_and_features() {
    let f = Command::data(0x112233445566, 0x1234, true, true, true, Some(31)).unwrap();
    assert_eq!(
        &f.0[..14],
        &[0x27, 0x80, 0x61, 0x34, 0x66, 0x55, 0x44, 0xc0, 0x33, 0x22, 0x11, 0x12, 0xf8, 0]
    );
    assert!(Command::data(0, 1, false, false, true, Some(32)).is_none());
    assert!(Command::data(1 << 48, 1, false, false, true, None).is_none());
    assert_eq!(
        Command::data(0, 65536, false, false, true, None).unwrap().0[12..14],
        [0, 0]
    );
    assert_eq!(ata::header(128, 3, true, false), [0x30045, 128]);
    assert_eq!(ata::prd(2, 4096), Some([2, 4095 << 32]));
    assert!(ata::prd(1, 4).is_none());
    assert!(ata::prd(0, 0).is_none());
    let ranges = ata::trim(4, 65536).unwrap();
    assert_eq!(ranges[..3], [65535 << 48 | 4, 1 << 48 | 65539, 0]);
    assert!(ata::trim(4, ata::MAX_TRIM + 1).is_none());
}

#[test]
fn log_names_only_active_commands() {
    let mut log = [0; 512];
    log[..5].copy_from_slice(&[31, 0, 0x51, 0x40, 1]);
    log[511] = 0u8.wrapping_sub(31 + 0x51 + 0x40 + 1);
    assert!(ErrorLog::parse(&log, 1).is_none());
    let error = ErrorLog::parse(&log, 1 << 31).unwrap();
    assert_eq!(
        (error.tag, error.lba, error.status.reason()),
        (31, 1, "uncorrectable data")
    );
    log[0] |= 128;
    assert!(ErrorLog::parse(&log, u32::MAX).is_none());
}

#[test]
fn no_arbitrary_pass_through() {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x85;
    cdb[14] = 0xb0;
    cdb[4] = 0xd0;
    assert_eq!(Query::parse(&cdb), Some(Query::Smart(0xd0)));
    cdb[4] = 0xd8;
    assert_eq!(Query::parse(&cdb), None);
    cdb[14] = 0x35;
    assert_eq!(Query::parse(&cdb), None);
}

#[test]
fn only_the_directory_is_public() {
    let mut cdb = [0; 16];
    cdb[0] = 0x85;
    cdb[14] = 0x2f;
    let directory = Query::parse(&cdb).unwrap().command();
    assert_eq!(directory, Command::log(0));
    cdb[8] = 0x10;
    assert!(Query::parse(&cdb).is_none());
}

#[test]
fn legacy_disk_and_bad_log_checksum() {
    let mut p = disk();
    set(&mut p, 83, 0);
    set(&mut p, 60, 0xffff);
    set(&mut p, 61, 0xfff);
    let disk = Identify::parse(&p).unwrap();
    assert_eq!((disk.sectors, disk.depth, disk.trim), (0xfffffff, 0, 0));
    let f = Command::data(0x0a123456, 256, false, false, false, None).unwrap();
    assert_eq!(f.0[2], 0xc8);
    assert_eq!(f.0[7], 0x4a);
    assert_eq!(f.0[12], 0);
    assert!(Command::data(0x0fffffff, 2, false, false, false, None).is_none());
    let mut log = [0; 512];
    log[2] = 0x51;
    assert!(ErrorLog::parse(&log, 1).is_none());
}

#[test]
fn a_flush_cannot_cross_the_queue() {
    let mut active = ata::Active::default();
    for slot in 0..32 {
        assert_eq!(active.reserve(32, true), Some(slot));
        assert!(active.queued());
        assert_eq!(active.reserve(32, false), None);
    }
    assert_eq!(active.reserve(255, true), None);
    assert_eq!(active.reap(0x8000_0001), 0x7fff_fffe);
    assert_eq!(active.reserve(32, true), Some(1));
    assert_eq!(active.reap(0), 0x8000_0003);
    assert_eq!(active.reserve(32, false), Some(0));
    assert!(!active.queued());
    assert_eq!(active.reserve(32, true), None);
    assert_eq!(active.reap(1 << 4), 1);
    assert_eq!(active.mask(), 0);
    assert_eq!(active.reserve(0, true), Some(0));
    assert_eq!(active.reserve(0, true), None);
    assert!(!active.queued());
}

#[test]
fn revalidation_ignores_settings_but_checks_identity_and_capacity() {
    let original = Identify::parse(&disk()).unwrap();
    let mut found = original.clone();
    found.cache = !found.cache;
    found.firmware.clear();
    assert!(original.same_device(&found));
    for change in [
        |id: &mut Identify| id.packet = true,
        |id: &mut Identify| id.serial.clear(),
        |id: &mut Identify| id.model.clear(),
        |id: &mut Identify| id.sectors -= 1,
        |id: &mut Identify| id.logical *= 8,
    ] {
        let mut other = original.clone();
        change(&mut other);
        assert!(!original.same_device(&other));
    }
}

#[test]
fn port_mask_uses_the_last_port_number_only_when_pi_is_empty() {
    use ata::capability::ports;
    assert_eq!(ports(0, 0), 1);
    assert_eq!(ports(5, 0), 0x3f);
    assert_eq!(ports(31, 0), u32::MAX);
    assert_eq!(ports(5, 0x21), 0x21);
}

#[test]
fn aborted_neighbors_keep_their_retries() {
    let mut counts = [Some(0); 32];
    for failed in (0..32).step_by(4) {
        for (slot, count) in counts.iter_mut().enumerate() {
            *count = count.and_then(|tries| ata::retry(slot, 1 << failed, tries));
        }
    }
    for (slot, count) in counts.into_iter().enumerate() {
        assert_eq!(count, (slot % 4 != 0).then_some(0));
    }
    assert_eq!(ata::retry(1, 0, 4), Some(5));
    assert_eq!(ata::retry(1, 1, 5), Some(5));
    assert_eq!(ata::retry(1, 0, 5), None);
}

#[test]
fn a_refused_command_needs_no_reset() {
    // ABRT, an address out of range, bad media, and a device fault.
    for (status, error) in [(0x51, 0x04), (0x51, 0x10), (0x41, 0x40), (0x61, 0x04)] {
        assert!(Status(status, error).refused(false));
    }
    // Damaged on the cable, but the sense key of a packet device.
    assert!(!Status(0x51, 0x84).refused(false));
    assert!(Status(0x51, 0xb4).refused(true));
    // No error, still busy, with data to move, and not ready.
    for status in [0x50, 0xd1, 0x59, 0x11] {
        assert!(!Status(status, 0x04).refused(false));
    }
}

#[test]
fn data_damaged_on_the_cable_is_sent_again() {
    // ICRC and ABRT, for the command in slot 3.
    let mut log = [0; 512];
    log[..4].copy_from_slice(&[3, 0, 0x41, 0x84]);
    log[511] = 0u8.wrapping_sub(3 + 0x41 + 0x84);
    let error = ErrorLog::parse(&log, 0b1010).unwrap();
    assert_eq!(error.status.reason(), "interface CRC error");
    let blamed = |status: Status| Blame {
        failed: 1 << error.tag,
        garbled: status.garbled(),
    };
    let blame = blamed(error.status);
    assert_eq!(blame.retry(3, 0), Some(1));
    assert_eq!(blame.retry(3, 4), Some(5));
    assert_eq!(blame.retry(3, 5), None);
    assert_eq!(blame.retry(1, 5), Some(5));

    // Bad media, a refused command and a device fault are final.
    for status in [(0x41, 0xc0), (0x41, 0x40), (0x41, 0x04), (0x61, 0x84)] {
        let blame = blamed(Status(status.0, status.1));
        assert_eq!(blame.retry(3, 0), None);
        assert_eq!(blame.retry(1, 5), Some(5));
    }
    // With nobody to blame, every command uses a retry.
    assert_eq!(Blame::default().retry(3, 0), Some(1));
}
