use core::mem::{size_of, MaybeUninit};

/// A `#[repr(C)]` type built only from integers, with no padding bytes.
///
/// Every byte of a value is initialized and every bit pattern is a valid value,
/// so a value converts to and from raw user memory bytes as is.
///
/// # Safety
///
/// Implement this only through [`pod!`], which checks both properties at compile time.
pub unsafe trait Pod: Copy + 'static {
    /// The all-zero value.
    fn zeroed() -> Self {
        // SAFETY: all-zero bytes are a valid value of every `Pod` type.
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `Pod` types have no padding, so all `size_of::<Self>()` bytes are initialized.
        unsafe { core::slice::from_raw_parts((self as *const Self).cast(), size_of::<Self>()) }
    }

    /// Reads a value from the start of `bytes`, or `None` if `bytes` is too short.
    fn read_from(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < size_of::<Self>() {
            return None;
        }
        // SAFETY: the length is checked above, and any bit pattern is a valid `Pod` value.
        Some(unsafe { bytes.as_ptr().cast::<Self>().read_unaligned() })
    }

    /// The values that follow each other in `bytes`, but for one at the end
    /// that is cut off.
    fn all_from(bytes: &[u8]) -> impl Iterator<Item = Self> {
        let starts = (0..bytes.len() / size_of::<Self>()).map(|index| index * size_of::<Self>());
        starts.map(|at| Self::read_from(&bytes[at..]).expect("a whole value"))
    }
}

macro_rules! pod_primitives {
    ($($t:ty),*) => { $(unsafe impl Pod for $t {})* };
}
pod_primitives!(u8, u16, u32, u64, u128, i8, i16, i32, i64);

// SAFETY: an array of padding-free elements has no padding.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

/// Declares a `#[repr(C)]` struct, checks its size, and implements [`Pod`] for it.
///
/// The struct must spell out every padding byte as a field: the macro fails to
/// compile when the field sizes do not add up to the struct size.
macro_rules! pod {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            $($(#[$field_meta:meta])* pub $field:ident: $ty:ty,)*
        }
        size = $size:expr;
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(C)]
        pub struct $name {
            $($(#[$field_meta])* pub $field: $ty,)*
        }

        const _: () = {
            assert!(core::mem::size_of::<$name>() == $size);
            assert!(
                core::mem::size_of::<$name>() == 0 $(+ core::mem::size_of::<$ty>())*,
                "struct has implicit padding"
            );
        };
        const _: fn() = || {
            fn is_pod<T: $crate::Pod>() {}
            $(is_pod::<$ty>();)*
        };

        // SAFETY: `repr(C)`, every field is `Pod`, and the assertions above rule out padding.
        unsafe impl $crate::Pod for $name {}
    };
}

/// Asserts at compile time that each field of `$ty` sits at the given offset.
macro_rules! offsets {
    ($ty:ty { $($field:ident: $offset:expr),* $(,)? }) => {
        const _: () = {
            $(assert!(core::mem::offset_of!($ty, $field) == $offset);)*
        };
    };
}

pub(crate) use {offsets, pod};
