use vfs::ahead::Reads;

#[test]
fn a_sequential_reader_keeps_a_growing_window_in_flight() {
    let mut reads = Reads::default();
    assert_eq!(reads.plan(0, 0), (0..32, None));
    assert_eq!(reads.plan(1, 1), (1..2, Some(32..64)));
    let mut frontier = 64;
    for page in 2..10_000 {
        let (wanted, ahead) = reads.plan(page, page);
        assert_eq!(wanted, page..page + 1);
        if let Some(ahead) = ahead {
            assert_eq!(ahead.start, frontier, "no page is left out");
            assert!(ahead.end - ahead.start <= 1024);
            frontier = ahead.end;
        }
        assert!(frontier > page + 1, "the window ends before the reader");
    }
}

#[test]
fn a_read_elsewhere_ends_the_run() {
    let mut reads = Reads::default();
    reads.plan(0, 3);
    reads.plan(4, 7);
    assert_eq!(reads.plan(1000, 1003), (1000..1004, None));
    assert_eq!(reads.plan(1003, 1003), (1003..1004, None), "the same page");
}
