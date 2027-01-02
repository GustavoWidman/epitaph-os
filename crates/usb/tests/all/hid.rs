use usb::hid::Layout;

#[test]
fn absolute_axes_use_the_logical_range() {
    let layout = Layout::parse(&[
        5, 1, 9, 48, 21, 0, 38, 255, 255, 117, 16, 149, 1, 129, 2, 9, 49, 22, 0, 128, 38, 255, 127,
        129, 2,
    ])
    .unwrap();
    assert_eq!(
        layout.absolute_ranges().collect::<Vec<_>>(),
        [(0, (0, 65535)), (1, (-32768, 32767))]
    );
    assert_eq!(
        layout.decode(&[255; 4]).unwrap().axes,
        [(false, 0, 65535), (false, 1, -1)]
    );
}

#[test]
fn keyboard_leds_rollover_and_modifiers() {
    // A boot-compatible keyboard with an array and LED padding.
    let b = [
        5, 1, 9, 6, 161, 1, 5, 7, 25, 224, 41, 231, 21, 0, 37, 1, 117, 1, 149, 8, 129, 2, 149, 1,
        117, 8, 129, 1, 149, 5, 117, 1, 5, 8, 25, 1, 41, 5, 145, 2, 149, 1, 117, 3, 145, 1, 149, 6,
        117, 8, 21, 0, 37, 101, 5, 7, 25, 0, 41, 101, 129, 0, 192,
    ];
    for layout in [Layout::boot_keyboard(), Layout::parse(&b).unwrap()] {
        assert_eq!(
            layout.decode(&[2, 0, 4, 5, 0, 0, 0, 0]).unwrap().keys,
            [42, 30, 48]
        );
        assert!(layout.decode(&[0, 0, 1, 1, 1, 1, 1, 1]).is_none());
        assert_eq!(layout.leds(6).unwrap(), (0, vec![6]));
    }
}
#[test]
fn mouse_with_id_and_signed_wheel() {
    let b = [
        5, 1, 9, 2, 161, 1, 133, 7, 9, 1, 161, 0, 5, 9, 25, 1, 41, 3, 21, 0, 37, 1, 149, 3, 117, 1,
        129, 2, 149, 1, 117, 5, 129, 1, 5, 1, 9, 48, 9, 49, 9, 56, 21, 129, 37, 127, 117, 8, 149,
        3, 129, 6, 192, 192,
    ];
    let layout = Layout::parse(&b).unwrap();
    let sample = layout.decode(&[7, 5, 253, 100, 255]).unwrap();
    assert_eq!(sample.keys, [272, 274]);
    assert_eq!(sample.axes, [(true, 0, -3), (true, 1, 100), (true, 8, -1)]);
    assert!(layout.decode(&[7, 5, 1]).is_none());
    assert!(layout.decode(&[6, 5, 1, 2, 3]).is_none());
    let mut seed = 0xa543871u32;
    for n in 0..10000 {
        let mut data = b;
        for _ in 0..4 {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            data[seed as usize % b.len()] = (seed >> 24) as u8;
        }
        if let Some(l) = Layout::parse(&data[..n % (b.len() + 1)]) {
            let _ = l.decode(&data);
            let _ = l.leds(7);
        }
    }
}
