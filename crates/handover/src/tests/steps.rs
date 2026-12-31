use crate::{
    page::Page,
    section::Sum,
    steps::{Steps, LEFT, MOST},
    PAGE_SIZE,
};

fn steps() -> Steps {
    let mut steps = Steps::NONE;
    steps.start(1000);
    steps.add("programs at rest", 1500, [0, 3]);
    steps.add("files at rest", 9500, [2, 700]);
    steps
}

/// The name of each step, and what it took.
fn took(steps: &Steps) -> Vec<(String, u64, [u32; 2])> {
    let all = (0..).map_while(|at| steps.took(at));
    all.map(|took| (took.name().into(), took.ticks, [took.reads, took.writes]))
        .collect()
}

fn read(page: &Page) -> Option<Steps> {
    let mut steps = Steps::NONE;
    steps.go_on_from(page).map(|()| steps)
}

/// The next kernel may be a newer one, so the test has the bytes in full.
#[test]
fn the_bytes_of_this_version_stay() {
    let mut page = [0; PAGE_SIZE];
    steps().write(&mut page);
    let mut rest = vec![2, 0, 0, 0];
    rest.extend(1000_u64.to_le_bytes());
    for (name, end, reads, writes) in [
        ("programs at rest", 1500_u64, 0_u32, 3_u32),
        ("files at rest", 9500, 2, 700),
    ] {
        let mut entry = name.as_bytes().to_vec();
        entry.resize(32, 0);
        entry.extend(end.to_le_bytes());
        entry.extend([reads, writes].iter().flat_map(|count| count.to_le_bytes()));
        rest.extend(entry);
    }
    rest.resize(PAGE_SIZE - 1024 - 12, 0);
    let mut wanted = vec![0; 1024];
    wanted.extend(b"EPISTEP1");
    wanted.extend(Sum::of(&rest).checksum.to_le_bytes());
    wanted.extend(rest);
    assert!(page[..] == wanted[..]);
}

#[test]
fn what_each_step_took_comes_back() {
    let mut page = [0; PAGE_SIZE];
    steps().write(&mut page);
    let read = read(&page).unwrap();
    assert_eq!(read.begin(), 1000);
    let wanted = [
        ("programs at rest".into(), 500, [0, 3]),
        ("files at rest".into(), 8000, [2, 700]),
    ];
    assert_eq!(took(&read), wanted);
    assert_eq!(read.ticks(), 8500);
}

#[test]
fn a_page_without_steps_or_with_damaged_ones_has_none() {
    let mut page: Page = [0; PAGE_SIZE];
    assert!(read(&page).is_none());
    steps().write(&mut page);
    for at in [1024, 1032, 1036, 1040, 1048, 2000, PAGE_SIZE - 1] {
        page[at] ^= 1;
        assert!(read(&page).is_none(), "byte {at}");
        page[at] ^= 1;
    }
    // More than there is room for, by a kernel that is wrong.
    page[1036..1040].copy_from_slice(&(LEFT as u32 + 1).to_le_bytes());
    let sum = Sum::of(&page[1036..]).checksum;
    page[1032..1036].copy_from_slice(&sum.to_le_bytes());
    assert!(read(&page).is_none());
}

#[test]
fn a_long_name_is_cut_off_between_two_characters() {
    let mut steps = Steps::NONE;
    steps.add("0123456789012345678901234567890é", 1, [0; 2]);
    let (name, ..) = &took(&steps)[0];
    assert_eq!(name, "0123456789012345678901234567890");
}

#[test]
fn the_last_step_takes_in_what_there_is_no_room_for() {
    let fill = |steps: &mut Steps, more: usize| {
        for _ in 0..more {
            let end = steps.begin() + steps.ticks() + 10;
            steps.add("step", end, [1, 2]);
        }
    };
    let step = |ticks, reads, writes| Some(("step".into(), ticks, [reads, writes]));
    let mut steps = Steps::NONE;
    steps.start(7);
    fill(&mut steps, LEFT + 5);
    let mut page = [0; PAGE_SIZE];
    steps.write(&mut page);
    let mut read = read(&page).unwrap();
    let mut left = took(&read);
    assert_eq!(left.len(), LEFT);
    assert_eq!(left.pop(), step(60, 6, 12));
    assert_eq!(read.ticks(), (LEFT as u64 + 5) * 10);
    // Those of the next kernel have room of their own.
    fill(&mut read, MOST - LEFT + 2);
    let mut all = took(&read);
    assert_eq!(all.len(), MOST);
    assert_eq!(all.pop(), step(30, 3, 6));
    assert_eq!(all.pop(), step(10, 1, 2));
}
