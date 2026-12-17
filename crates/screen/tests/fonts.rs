use screen::{Font, LARGE, SMALL};

#[test]
fn console_fonts() {
    for (file, width) in [(SMALL, 8), (LARGE, 16)] {
        let font = Font::parse(file).unwrap();
        assert_eq!((font.width(), font.height()), (width, 2 * width));
        for c in "Éß┘─│↑↓←→█▄�".chars() {
            assert!(font.glyph(c).unwrap().iter().any(|&b| b != 0));
        }
        for i in 0..95 {
            let offset = 32 + i * width * width / 4;
            assert_eq!(
                font.glyph((32 + i) as u8 as char).unwrap(),
                &file[offset..offset + width * width / 4]
            );
        }
        for end in (0..40).chain(file.len() - 8..file.len()) {
            assert!(Font::parse(&file[..end]).is_none());
        }
    }
}

#[test]
fn psf1_aliases() {
    let mut file = vec![0x36, 4, 4, 1];
    file.extend(0..=255);
    for code in 0..256u16 {
        if code == 23 {
            for alias in [0x2603u16, 0x2604, 0xfffe, 0x2605, 0x2606] {
                file.extend(alias.to_le_bytes());
            }
        }
        file.extend([255, 255]);
    }
    let font = Font::parse(&file).unwrap();
    assert_eq!(font.glyph('☃'), Some(&[23][..]));
    assert_eq!(font.glyph('☄'), font.glyph('☃'));
    assert!(font.glyph('★').is_none());
    for end in 0..file.len() {
        assert!(Font::parse(&file[..end]).is_none());
    }
}
