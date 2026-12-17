use keymap::{Action::*, Keyboard, Mode, Modifiers, Tables};

#[test]
fn modifiers_across_consoles() {
    let tables = Tables::us();
    let mut keys = Modifiers::default();
    let mut first = Keyboard::default();
    let mut second = Keyboard::default();
    keys.event(&tables, &mut first, 56, 1);
    assert_eq!(keys.event(&tables, &mut first, 60, 1), Switch(2));
    keys.event(&tables, &mut second, 56, 0);
    assert_eq!(keys.event(&tables, &mut second, 30, 1), Input(vec![b'a']));
    keys.event(&tables, &mut second, 58, 1);
    assert_eq!(second.leds(), 4);
    assert_eq!(keys.event(&tables, &mut second, 30, 1), Input(vec![b'A']));
    keys.event(&tables, &mut second, 42, 1);
    assert_eq!(keys.event(&tables, &mut second, 30, 1), Input(vec![b'a']));
    assert_eq!(keys.event(&tables, &mut second, 104, 1), Scroll(-1));
}

#[test]
fn loaded_symbols_and_raw_modes() {
    let mut tables = Tables::us();
    tables.set([0, 40], 0x401);
    let mut keys = Modifiers::default();
    let mut kb = Keyboard::default();
    assert_eq!(keys.event(&tables, &mut kb, 40, 1), None);
    assert_eq!(
        keys.event(&tables, &mut kb, 18, 1),
        Input("é".as_bytes().to_vec())
    );
    kb.mode = Mode::Raw;
    assert_eq!(keys.event(&tables, &mut kb, 103, 1), Input(vec![224, 72]));
    kb.mode = Mode::MediumRaw;
    assert_eq!(keys.event(&tables, &mut kb, 103, 0), Input(vec![231]));
    kb.mode = Mode::Off;
    assert_eq!(keys.event(&tables, &mut kb, 18, 1), None);
}

#[test]
fn function_strings_and_keypad() {
    let tables = Tables::us();
    let mut keys = Modifiers::default();
    let mut kb = Keyboard::default();
    assert_eq!(
        keys.event(&tables, &mut kb, 59, 1),
        Input(b"\x1b[[A".to_vec())
    );
    kb.keypad = true;
    assert_eq!(
        keys.event(&tables, &mut kb, 71, 1),
        Input(b"\x1bOw".to_vec())
    );
    keys.event(&tables, &mut kb, 29, 1);
    keys.event(&tables, &mut kb, 56, 1);
    assert_eq!(keys.event(&tables, &mut kb, 111, 1), Reboot);
    keys.event(&tables, &mut kb, 99, 1);
    assert_eq!(keys.event(&tables, &mut kb, 20, 1), SysRq(b't'));
}
