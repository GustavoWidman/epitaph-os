//! Code and metadata shared by both emitters.
#[cfg(feature = "profile")]
use crate::emit;
use crate::{Arch, Block, Exit, Instruction};
use alloc::{boxed::Box, vec::Vec};
use core::cell::Cell;

/// An external direct edge. The original bytes fall through to a stub
/// which writes the destination PC and returns to the dispatcher.
#[derive(Debug, Clone, Copy)]
pub struct Link {
    /// Offset of the host jump.
    pub offset: usize,
    /// Guest entry address to resolve.
    pub target: u64,
}

/// Generated control flow, including every synchronous fault site.
#[derive(Debug)]
pub struct Unit {
    // The address is embedded in code, so the allocation must outlive
    // all links. Only one guest thread can enter a cache.
    pub(crate) remaining: Option<Box<Cell<u64>>>,
    /// Code and sites. The exit describes the entry basic block only.
    pub text: Block,
    /// Offset of the entry after the C ABI prologue.
    pub entry: usize,
    /// Direct edges that leave the unit.
    pub links: Vec<Link>,
    /// Ordered Arm access offsets and replacement branches. The target
    /// performs the same transfer with ordinary alignment and barriers.
    pub alignment: Vec<(usize, [u8; 4])>,
    /// Identifies the register and floating-point conventions in
    /// a synchronous signal frame.
    pub guest: Arch,
    /// Additional guest slots cached in R10 and R11 inside this unit.
    /// Their identities can change only at external links.
    pub locals: [Option<u8>; 2],
    /// Trap and division exits in the order of their return tokens.
    pub stops: Vec<Exit>,
    /// Boundaries used only when installing execution counters.
    #[cfg(feature = "profile")]
    pub(crate) layout: emit::profile::Layout,
}

pub(super) struct Node {
    pub pc: u64,
    pub instructions: Vec<Instruction>,
    pub exit: Exit,
    pub targets: Vec<u64>,
}
