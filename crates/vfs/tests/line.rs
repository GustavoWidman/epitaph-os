//! [`Line`] against a plain vector.

use vfs::Line;

/// Small deterministic pseudo-random numbers (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

#[test]
fn members_leave_from_anywhere() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let (mut line, mut model) = (Line::new(), Vec::new());
    let mut longest = 0;
    for round in 0..60_000u64 {
        // Grows past a thousand, more than are kept in one piece, and shrinks
        // to none, again and again.
        let grows = (round / 6000).is_multiple_of(2);
        match random.below(8) {
            0 => {
                let most = [random.below(4), 300][usize::from(random.below(64) == 0)];
                let part = random.below(7) as u64;
                let mut got = Vec::new();
                let count = line.extract(most as u32, |one| one % 7 == part, |one| got.push(one));
                let want: Vec<u64> = model
                    .iter()
                    .map(|&(_, one)| one)
                    .filter(|one| one % 7 == part)
                    .take(most)
                    .collect();
                assert_eq!((count as usize, &got), (want.len(), &want));
                model.retain(|(_, one)| !want.contains(one));
            }
            choice if (choice < 7) == grows || model.is_empty() => {
                model.push((line.push(round), round));
            }
            _ => {
                let (place, one) = model.remove(random.below(model.len()));
                assert_eq!(line.remove(place), Some(one));
                assert_eq!(line.remove(place), None);
            }
        }
        assert_eq!(line.len(), model.len());
        assert_eq!(line.is_empty(), model.is_empty());
        let got = line.iter().map(|(place, &one)| (place, one));
        assert!(got.eq(model.iter().copied()));
        assert!(line
            .iter_mut()
            .map(|one| *one)
            .eq(model.iter().map(|one| one.1)));
        longest = longest.max(line.len());
    }
    assert!(longest > 1000, "it had no more than {longest} members");
}
