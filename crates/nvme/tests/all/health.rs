//! What a controller says of its temperature.

use nvme::{celsius, controller, Query, Temperatures};

#[test]
fn the_health_log_has_the_whole_and_the_sensors() {
    let mut page = [0; 4096];
    page[1..3].copy_from_slice(&320u16.to_le_bytes());
    page[200..202].copy_from_slice(&321u16.to_le_bytes());
    page[214..216].copy_from_slice(&328u16.to_le_bytes());
    page[216] = 0xff;
    let read = Temperatures::read(&page);
    assert_eq!(read.0, [320, 321, 0, 0, 0, 0, 0, 0, 328]);
    assert_eq!(celsius(read.0[0]), 46_850);
    assert_eq!(celsius(0), -273_150);
}

#[test]
fn the_controller_says_where_it_gets_too_hot() {
    let mut page = [0; 4096];
    assert_eq!(controller(&page).warm, None);
    page[266..270].copy_from_slice(&[0x57, 0x01, 0x75, 0x01]);
    let limits = controller(&page);
    assert_eq!((limits.warm, limits.hot), (Some(343), Some(373)));
}

#[test]
fn the_drivers_own_query_is_one_that_programs_may_send() {
    let words = [127 << 16 | 2, 0, 0, 0, 0, 0];
    assert_eq!(Some(Query::health()), Query::parse(0x02, u32::MAX, words));
    assert_eq!(Query::health().len(), 512);
}
