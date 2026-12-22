//! The protocol between two ends, against a recording of another
//! implementation, and against itself on networks that lose, repeat and
//! reorder what they carry.

mod allowed;
mod cookies;
mod ends;
mod hostile;
mod network;
mod timing;
mod transcript;
