use vfs::{Told, WriteErrors};

#[test]
fn everyone_with_the_file_open_hears_once() {
    let errors = WriteErrors::default();
    let (first, second) = (errors.told(), errors.told());
    assert!(!errors.tell(&first));
    errors.record();
    errors.record();
    assert!(errors.tell(&first));
    assert!(!errors.tell(&first));
    assert!(errors.tell(&second));
    assert!(!errors.tell(&second));
    errors.record();
    assert!(errors.tell(&second));
    assert!(errors.tell(&first));
    assert!(!errors.tell(&first));
}

#[test]
fn a_later_open_hears_what_nobody_was_told() {
    let errors = WriteErrors::default();
    errors.record();
    let early = errors.told();
    assert!(errors.tell(&early));
    let late = errors.told();
    assert!(!errors.tell(&late));
    assert!(errors.tell(&Told::default()));
    errors.record();
    assert!(errors.tell(&late));
}

#[test]
fn one_of_many_callers_hears() {
    for _ in 0..200 {
        let errors = WriteErrors::default();
        let told = errors.told();
        errors.record();
        let heard = std::thread::scope(|scope| {
            let ask = || errors.tell(&told);
            let callers: Vec<_> = (0..4).map(|_| scope.spawn(ask)).collect();
            callers
                .into_iter()
                .map(|caller| caller.join().unwrap())
                .filter(|&heard| heard)
                .count()
        });
        assert_eq!(heard, 1);
    }
}
