use abi::Errno::{EIO, ENOSPC};
use vfs::{Told, WriteErrors};

#[test]
fn everyone_with_the_file_open_hears_once() {
    let errors = WriteErrors::default();
    let (first, second) = (errors.told(), errors.told());
    assert_eq!(errors.tell(&first), Ok(()));
    errors.record(EIO);
    errors.record(EIO);
    assert_eq!(errors.tell(&first), Err(EIO));
    assert_eq!(errors.tell(&first), Ok(()));
    assert_eq!(errors.tell(&second), Err(EIO));
    assert_eq!(errors.tell(&second), Ok(()));
    errors.record(EIO);
    assert_eq!(errors.tell(&second), Err(EIO));
    assert_eq!(errors.tell(&first), Err(EIO));
    assert_eq!(errors.tell(&first), Ok(()));
}

#[test]
fn a_later_open_hears_what_nobody_was_told() {
    let errors = WriteErrors::default();
    errors.record(EIO);
    let early = errors.told();
    assert_eq!(errors.tell(&early), Err(EIO));
    let late = errors.told();
    assert_eq!(errors.tell(&late), Ok(()));
    assert_eq!(errors.tell(&Told::default()), Err(EIO));
    errors.record(EIO);
    assert_eq!(errors.tell(&late), Err(EIO));
}

#[test]
fn the_last_error_is_the_one_that_is_told() {
    let errors = WriteErrors::default();
    let (first, second) = (errors.told(), errors.told());
    errors.record(EIO);
    errors.record(ENOSPC);
    assert_eq!(errors.tell(&first), Err(ENOSPC));
    errors.record(EIO);
    assert_eq!(errors.tell(&first), Err(EIO));
    assert_eq!(errors.tell(&second), Err(EIO));
    assert_eq!(errors.tell(&second), Ok(()));
}

#[test]
fn one_of_many_callers_hears() {
    for _ in 0..200 {
        let errors = WriteErrors::default();
        let told = errors.told();
        errors.record(EIO);
        let heard = std::thread::scope(|scope| {
            let ask = || errors.tell(&told);
            let callers: Vec<_> = (0..4).map(|_| scope.spawn(ask)).collect();
            callers
                .into_iter()
                .map(|caller| caller.join().unwrap())
                .filter(|heard| heard.is_err())
                .count()
        });
        assert_eq!(heard, 1);
    }
}

#[test]
fn is_untold_until_somebody_hears_of_it() {
    let (errors, told) = (WriteErrors::default(), Told::default());
    assert!(!errors.is_untold());
    for err in [EIO, ENOSPC] {
        errors.record(err);
        assert!(errors.is_untold());
        assert_eq!(errors.tell(&told), Err(err));
        assert!(!errors.is_untold());
        assert_eq!(errors.tell(&told), Ok(()));
    }
}

/// What was lost under an earlier kernel is news to those only who had it open
/// then and did not ask.
#[test]
fn a_loss_goes_on_with_whoever_has_not_heard() {
    let (errors, heard, unheard) = (WriteErrors::default(), Told::default(), Told::default());
    assert_eq!(errors.unheard(&heard), None);
    errors.record(EIO);
    assert_eq!(errors.unheard(&heard), Some(EIO));
    assert_eq!(errors.tell(&heard), Err(EIO));
    assert_eq!(errors.unheard(&heard), None);
    assert_eq!(errors.unheard(&unheard), Some(EIO));

    let (errors, heard, unheard) = (WriteErrors::default(), Told::default(), Told::default());
    errors.lost_before(EIO);
    heard.hear(&errors);
    assert!(!errors.is_untold());
    assert_eq!(errors.tell(&errors.told()), Ok(()));
    assert_eq!(errors.tell(&heard), Ok(()));
    assert_eq!(errors.tell(&unheard), Err(EIO));
    assert_eq!(errors.tell(&unheard), Ok(()));
    errors.record(ENOSPC);
    errors.lost_before(EIO);
    assert_eq!(errors.tell(&heard), Err(ENOSPC));
}
