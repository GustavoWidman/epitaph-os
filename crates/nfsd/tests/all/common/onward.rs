//! Another server that goes on in the place of one.

use nfsd::{
    limits::Limits,
    state::{Arrival, KnownOpen, State},
    Outcome,
};

/// Puts a state together again from all that is known of one.
pub fn go_on<F: Clone>(state: &State<F>, limits: Limits, now: u64) -> State<F> {
    assert_eq!(state.owed(), None);
    let next = arrive(state, limits, now).unwrap();
    assert_eq!(next.known(now), state.known(now));
    assert!(next.known_before().eq(state.known_before()));
    assert!(next.known_leaving().eq(state.known_leaving()));
    assert!(next.known_clients().eq(state.known_clients()));
    let sessions = |state: &State<F>| {
        let all = state.known_sessions();
        let all =
            all.map(|(session, slots)| format!("{session:?} {:?}", slots.collect::<Vec<_>>()));
        all.collect::<Vec<_>>()
    };
    assert_eq!(sessions(&next), sessions(state));
    let of_open = |open: KnownOpen<'_, &F>| {
        let files = open.files.map(|file| file.is_some());
        let about = (open.place, open.client, open.serial, open.sequence);
        (about, open.owner.to_vec(), open.handle, files, open.kinds)
    };
    let opens = next.known_opens().map(of_open);
    assert!(opens.eq(state.known_opens().map(of_open)));
    assert!(next.known_lockers().eq(state.known_lockers()));
    let revoked = |state: &State<F>| {
        let mut all: Vec<_> = state.known_revoked().collect();
        all.sort_by_key(|one| (one.serial, one.place));
        all
    };
    assert_eq!(revoked(&next), revoked(state));
    next
}

fn arrive<F: Clone>(state: &State<F>, limits: Limits, now: u64) -> Outcome<State<F>> {
    let mut next = Arrival::new(limits, now, &state.known(now));
    for (name, is_done) in state.known_before() {
        next.before(name, is_done)?;
    }
    for name in state.known_leaving() {
        next.leaving(name)?;
    }
    for client in state.known_clients() {
        next.client(&client)?;
    }
    for (session, slots) in state.known_sessions() {
        next.session(&session, slots)?;
    }
    for open in state.known_opens() {
        next.open(KnownOpen {
            place: open.place,
            client: open.client,
            serial: open.serial,
            sequence: open.sequence,
            owner: open.owner,
            handle: open.handle,
            files: open.files.map(|file| file.cloned()),
            kinds: open.kinds,
        })?;
    }
    for locker in state.known_lockers() {
        next.locker(&locker)?;
    }
    for revoked in state.known_revoked() {
        next.revoked(&revoked)?;
    }
    next.finish()
}
