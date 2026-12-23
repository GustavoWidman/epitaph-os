//! The locks a filesystem keeps its state under. They come with its source,
//! as only the caller knows how to wait.

/// The kinds of locks a filesystem uses.
pub trait Locks {
    /// A lock whose holder may read from the source.
    type Mutex<T: Send>: Lock<T>;
    /// A lock for a few instructions. Its holder takes no other lock.
    type Spin<T: Send>: Lock<T>;
}

/// A value that one caller at a time uses.
pub trait Lock<T> {
    fn new(value: T) -> Self;

    /// Has `use_it` use the value, alone.
    fn with<R>(&self, use_it: impl FnOnce(&mut T) -> R) -> R;
}
