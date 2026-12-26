//! The image of a program's x87, SSE, AVX and AVX-512 registers in which the
//! `XSAVE` instruction writes them, and which signal frames, debuggers and
//! core dumps have: the one of `FXSAVE`, a header that says which registers
//! are there, and then the others, each where the CPU says.

use alloc::vec::Vec;
use core::ops::Range;

use abi::Errno;

/// The size of an FXSAVE image, which `NT_PRFPREG` is.
pub const FXSAVE_SIZE: usize = 512;
/// The size of an image without any registers that `FXSAVE` does not know.
pub const LEAST_SIZE: usize = FXSAVE_SIZE + 64;
/// The bits of the header and `XCR0` for the x87 and the SSE registers.
pub const X87: u64 = 1 << 0;
pub const SSE: u64 = 1 << 1;
/// The upper halves of the AVX registers.
pub const AVX: u64 = 1 << 2;
/// The mask registers, the upper halves of the first 16 vectors and the other
/// 16, which come together.
pub const AVX512: u64 = 0b111 << 5;

/// Where in the image the registers of one bit are that `FXSAVE` does not
/// know.
const PARTS: Range<usize> = 2..8;
/// The control word and what may be set in it, which belong to SSE and AVX.
const MXCSR: Range<usize> = 24..32;
/// What is of the x87 besides those.
const X87_PARTS: [Range<usize>; 2] = [0..24, 32..160];
/// The opcode and address of the last x87 instruction, and where its data was.
const X87_POINTERS: Range<usize> = 6..24;
const SSE_PART: Range<usize> = 160..416;
/// The x87 control word of a new program, the only register besides MXCSR
/// that is not zero in one: every exception is masked.
pub const FCW_DEFAULT: u16 = 0x037f;
/// The kernel notes in an image for a debugger what the header may name.
const NOTE: usize = 464;
/// The header: what is there, and 56 bytes that are zero. The CPU looks at
/// the first 16 of those.
const HEADER: Range<usize> = FXSAVE_SIZE..LEAST_SIZE;
const LOOKED_AT: Range<usize> = FXSAVE_SIZE + 8..FXSAVE_SIZE + 24;
const UNUSED: Range<usize> = LOOKED_AT.end..LEAST_SIZE;

/// Which registers programs have, and where the CPU puts them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    features: u64,
    size: usize,
    parts: [Range<usize>; 8],
}

impl Layout {
    /// The layout of `features`, of which `place` says where in the image the
    /// CPU puts those of a bit.
    pub fn new(features: u64, place: impl Fn(usize) -> Range<usize>) -> Layout {
        let mut parts = [const { 0..0 }; 8];
        let mut size = LEAST_SIZE;
        for bit in PARTS.filter(|bit| features & 1 << bit != 0) {
            parts[bit] = place(bit);
            size = size.max(parts[bit].end);
        }
        Layout {
            features,
            size,
            parts,
        }
    }

    pub fn features(&self) -> u64 {
        self.features
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// What a debugger sees of the registers in `saved`.
    pub fn read(&self, saved: &[u8]) -> Vec<u8> {
        let mut image = Vec::with_capacity(self.size);
        self.read_to(saved, &mut image);
        image
    }

    /// Has `image`, which is empty, be [`Self::read`]. With room for
    /// [`Self::size`] it takes no memory.
    pub fn read_to(&self, saved: &[u8], image: &mut Vec<u8>) {
        self.registers(saved, image);
        image[NOTE..][..8].copy_from_slice(&self.features.to_le_bytes());
    }

    /// The part of [`Self::read`] that `FXSAVE` knows.
    pub fn read_fxsave(&self, saved: &[u8]) -> Vec<u8> {
        let mut image = Vec::with_capacity(self.size);
        self.registers(saved, &mut image);
        image.truncate(FXSAVE_SIZE);
        image
    }

    /// Fills `image` with the registers of `saved`. Of those that its header leaves out, which
    /// are as in a new program, the CPU has not written the bytes: what is
    /// there is from before. MXCSR it writes and loads whatever the header
    /// says.
    fn registers(&self, saved: &[u8], image: &mut Vec<u8>) {
        image.extend_from_slice(&saved[..self.size]);
        image[NOTE..FXSAVE_SIZE].fill(0);
        let missing = self.features & !features_of(saved);
        if missing & X87 != 0 {
            X87_PARTS.into_iter().for_each(|part| image[part].fill(0));
            image[..2].copy_from_slice(&FCW_DEFAULT.to_le_bytes());
        }
        if missing & SSE != 0 {
            image[SSE_PART].fill(0);
        }
        for bit in PARTS.filter(|bit| missing & 1 << bit != 0) {
            image[self.parts[bit].clone()].fill(0);
        }
    }

    /// Whether the CPU has the same registers after it loads `one` as after
    /// `other`, whatever each has in place of those that its header leaves
    /// out. It does not look at the pointers to the last x87 instruction and
    /// its data, which some CPUs write only while an exception waits.
    pub fn is_same(&self, one: &[u8], other: &[u8]) -> bool {
        let byte = |image: &[u8], feature: u64, at: usize| match features_of(image) & feature {
            0 => FCW_DEFAULT.to_le_bytes().get(at).copied().unwrap_or(0),
            _ => image[at],
        };
        let same = |feature: u64, part: Range<usize>| {
            part.into_iter()
                .all(|at| byte(one, feature, at) == byte(other, feature, at))
        };
        one[MXCSR][..4] == other[MXCSR][..4]
            && same(X87, 0..X87_POINTERS.start)
            && same(X87, X87_PARTS[1].clone())
            && same(SSE, SSE_PART)
            && PARTS
                .filter(|bit| self.features & 1 << bit != 0)
                .all(|bit| same(1 << bit, self.parts[bit].clone()))
    }

    /// Whether the CPU loads an image with the header of `image`.
    pub fn has_header_of(&self, image: &[u8]) -> bool {
        features_of(image) & !self.features == 0 && is_zero(&image[LOOKED_AT])
    }

    /// The registers of `image` in `fresh`, which has those of a new program
    /// for what `image` leaves out. `EINVAL` if it has any that programs do
    /// not have, sets more of MXCSR than `mxcsr` has, or anything else of the
    /// header.
    pub fn write(&self, image: &[u8], fresh: &mut [u8], mxcsr: u32) -> Result<(), Errno> {
        if !self.has_header_of(image) || !is_zero(&image[UNUSED]) {
            return Err(Errno::EINVAL);
        }
        let there = features_of(image);
        let mut copy = |part: Range<usize>| fresh[part.clone()].copy_from_slice(&image[part]);
        if there & X87 != 0 {
            X87_PARTS.into_iter().for_each(&mut copy);
        }
        if there & (X87 | SSE | AVX) != 0 {
            if !is_mxcsr(image, mxcsr) {
                return Err(Errno::EINVAL);
            }
            copy(MXCSR);
        }
        if there & SSE != 0 {
            copy(SSE_PART);
        }
        for bit in PARTS.filter(|bit| there & 1 << bit != 0) {
            copy(self.parts[bit].clone());
        }
        set_features(fresh, there);
        Ok(())
    }
}

/// Which registers `image` says it has. The others are as in a new program.
pub fn features_of(image: &[u8]) -> u64 {
    u64::from_le_bytes(image[HEADER][..8].try_into().expect("8 bytes"))
}

/// Makes the header of `image` say that it has `features`.
pub fn set_features(image: &mut [u8], features: u64) {
    image[HEADER].fill(0);
    image[HEADER][..8].copy_from_slice(&features.to_le_bytes());
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

/// Whether `image`, which may be one of `FXSAVE`, sets nothing in MXCSR
/// besides `allowed`.
pub fn is_mxcsr(image: &[u8], allowed: u32) -> bool {
    let value = u32::from_le_bytes(image[MXCSR][..4].try_into().expect("4 bytes"));
    value & !allowed == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASK: u32 = 0xffff;

    /// Where an AMD CPU with AVX-512 puts the registers.
    fn place(bit: usize) -> Range<usize> {
        match bit {
            2 => 576..832,
            5 => 832..896,
            6 => 896..1408,
            7 => 1408..2432,
            _ => panic!("bit {bit}"),
        }
    }

    fn filled(size: usize) -> Vec<u8> {
        let mut image: Vec<u8> = (0..size).map(|at| (at % 251) as u8).collect();
        image[MXCSR].copy_from_slice(&[0x80, 0x1f, 0, 0, 0xff, 0xff, 0, 0]);
        image[HEADER].fill(0);
        image
    }

    #[test]
    fn an_image_reads_back() {
        let layout = Layout::new(X87 | SSE | AVX | AVX512, place);
        assert_eq!(layout.size(), 2432);
        let mut saved = filled(layout.size());
        set_features(&mut saved, X87 | SSE | AVX | AVX512);
        let image = layout.read(&saved);
        assert_eq!(image[NOTE], 0xe7);
        assert_eq!(image[NOTE + 8..FXSAVE_SIZE], [0; 40]);
        let mut fresh = vec![0; layout.size()];
        layout.write(&image, &mut fresh, MASK).unwrap();
        // All but what is no register.
        saved[416..FXSAVE_SIZE].fill(0);
        assert_eq!(fresh, saved);
    }

    #[test]
    fn a_debugger_sees_nothing_from_before() {
        let layout = Layout::new(X87 | SSE | AVX, place);
        let mut saved = filled(layout.size());
        for there in 0..8 {
            set_features(&mut saved, there);
            let image = layout.read(&saved);
            let has = |bits: u64| there & bits != 0;
            for (part, is_there) in [
                (2..24, has(X87)),
                (32..160, has(X87)),
                (24..32, true),
                (160..416, has(SSE)),
                (576..832, has(AVX)),
            ] {
                let want = match is_there {
                    true => saved[part.clone()].to_vec(),
                    false => vec![0; part.len()],
                };
                assert_eq!(image[part], want, "of {there:b}");
            }
            let fcw = if has(X87) {
                [saved[0], saved[1]]
            } else {
                [0x7f, 0x03]
            };
            assert_eq!(image[..2], fcw);
            assert_eq!(features_of(&image), there);
            assert_eq!(layout.read_fxsave(&saved)[..NOTE], image[..NOTE]);
        }
    }

    #[test]
    fn what_is_left_out_is_as_in_a_new_program() {
        let layout = Layout::new(X87 | SSE | AVX, place);
        assert_eq!(layout.size(), 832);
        let image = filled(layout.size());
        for there in 0..8 {
            let mut image = image.clone();
            set_features(&mut image, there);
            let new = vec![0xee; layout.size()];
            let mut fresh = new.clone();
            layout.write(&image, &mut fresh, MASK).unwrap();
            let has = |bits: u64| there & bits != 0;
            for (part, is_there) in [
                (0..24, has(X87)),
                (32..160, has(X87)),
                (24..32, there != 0),
                (160..416, has(SSE)),
                (576..832, has(AVX)),
            ] {
                let from = if is_there { &image } else { &new };
                assert_eq!(fresh[part.clone()], from[part], "of {there:b}");
            }
            assert_eq!(features_of(&fresh), there);
        }
    }

    #[test]
    fn images_are_the_same_if_their_registers_are() {
        let layout = Layout::new(X87 | SSE | AVX, place);
        let mut one = filled(layout.size());
        set_features(&mut one, X87 | SSE | AVX);
        for at in 0..layout.size() {
            let mut other = one.clone();
            other[at] ^= 1;
            let is_register = matches!(at, 0..6 | 24..28 | 32..416 | 576..832);
            if !HEADER.contains(&at) {
                assert_eq!(layout.is_same(&one, &other), !is_register, "byte {at}");
            }
        }
        // What the header leaves out is as in a new program, whatever is there.
        let mut new = vec![0; layout.size()];
        new[..2].copy_from_slice(&FCW_DEFAULT.to_le_bytes());
        new[MXCSR].copy_from_slice(&one[MXCSR]);
        for there in 0..8 {
            set_features(&mut one, there);
            let mut spelled_out = layout.read(&one);
            set_features(&mut spelled_out, X87 | SSE | AVX);
            assert!(layout.is_same(&one, &spelled_out), "of {there:b}");
            assert!(layout.is_same(&spelled_out, &one), "of {there:b}");
            assert_eq!(layout.is_same(&one, &new), there == 0, "of {there:b}");
        }
    }

    #[test]
    fn what_the_cpu_would_not_load_is_refused() {
        let layout = Layout::new(X87 | SSE | AVX, place);
        let write = |change: &dyn Fn(&mut [u8])| {
            let mut image = filled(layout.size());
            set_features(&mut image, SSE);
            change(&mut image);
            layout.write(&image, &mut vec![0; layout.size()], 0xffbf)
        };
        assert_eq!(write(&|_| ()), Ok(()));
        assert_eq!(write(&|image| image[512] = 0x22), Err(Errno::EINVAL));
        assert_eq!(write(&|image| image[519] = 0x80), Err(Errno::EINVAL));
        assert_eq!(write(&|image| image[520] = 1), Err(Errno::EINVAL));
        assert_eq!(write(&|image| image[575] = 1), Err(Errno::EINVAL));
        assert_eq!(write(&|image| image[24] = 0x40), Err(Errno::EINVAL));
        // The CPU does not look there, but a debugger is told.
        let mut image = filled(layout.size());
        image[536] = 1;
        assert!(layout.has_header_of(&image));
        assert_eq!(write(&|image| image[536] = 1), Err(Errno::EINVAL));
        // Nothing reads it.
        let unused = |image: &mut [u8]| {
            image[24] = 0x40;
            image[512] = 0;
        };
        assert_eq!(write(&unused), Ok(()));
    }
}
