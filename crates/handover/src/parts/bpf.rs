//! BPF programs with their maps, and the control groups that they run for.

use alloc::vec::Vec;

use crate::{
    section,
    wire::{choices, fields, Bytes, Field},
};

fields! {
    /// The numbers that were given out last. A map, a program and a link each
    /// have their own.
    pub struct BpfNumbers {
        pub map: u32,
        pub program: u32,
        pub link: u32,
    }

    pub struct BpfMap {
        pub number: u32,
        pub kind: BpfMapKind,
        /// Ends with a 0.
        pub name: [u8; 16],
        /// The bytes of a key and of a value.
        pub key: u32,
        pub value: u32,
        pub most_entries: u32,
        /// `map_flags` of `BPF_MAP_CREATE`.
        pub flags: u32,
        /// `BPF_MAP_FREEZE`.
        pub is_frozen: bool,
        /// One after the other, each with room for whole words: the values of an
        /// array, and a key with its value of any other. Of prefixes a key is as
        /// programs give it.
        pub entries: Bytes,
    }

    pub struct BpfProgram {
        pub number: u32,
        pub purpose: BpfPurpose,
        /// Ends with a 0.
        pub name: [u8; 16],
        /// The user who loaded it, and when that was.
        pub user: u32,
        pub loaded: u64,
        /// As a program gives them to `BPF_PROG_LOAD`, but with the number of a
        /// map in place of a descriptor.
        pub instructions: Bytes,
    }

    /// The programs that a control group has in one place.
    pub struct GroupPrograms {
        pub group: u64,
        pub hook: GroupHook,
        pub sharing: BpfSharing,
        /// In the order in which they run.
        pub programs: Vec<u32>,
        /// The one that `BPF_PROG_QUERY` tells, which begins with 1.
        pub revision: u64,
    }
}

choices! {
    pub enum BpfMapKind {
        1 => Hash,
        2 => Array,
        11 => Prefixes,
    }

    /// Where a program may run.
    pub enum BpfPurpose {
        /// For a socket. Nothing runs these.
        1 => Filter,
        /// For what a control group sends or receives.
        2 => Packets,
        3 => Devices,
        4 => Sockets(SocketEvent),
    }

    /// What a program of a control group runs for.
    pub enum GroupHook {
        1 => Received,
        2 => Sent,
        3 => Devices,
        4 => Sockets(SocketEvent),
    }

    pub enum SocketEvent {
        1 => Create,
        2 => Release,
        3 => Bind4,
        4 => Bind6,
        5 => Connect4,
        6 => Connect6,
        7 => Send4,
        8 => Send6,
    }

    /// Whether groups below may have programs besides.
    pub enum BpfSharing {
        1 => Alone,
        2 => Overridable,
        3 => Several,
    }
}

impl BpfMap {
    /// The bytes that a value has in [`BpfMap::entries`].
    pub fn value_room(&self) -> usize {
        (self.value as usize).next_multiple_of(size_of::<u64>())
    }

    /// The bytes that an entry has there.
    pub fn entry_room(&self) -> usize {
        match self.kind {
            BpfMapKind::Array => self.value_room(),
            BpfMapKind::Hash | BpfMapKind::Prefixes => self.key as usize + self.value_room(),
        }
    }

    /// The most bytes of entries that fit into a section.
    pub const MOST: usize = section::MOST_BYTES - Self::LEAST;
}

impl BpfProgram {
    /// The size of an instruction.
    pub const INSTRUCTION: usize = 8;

    /// The numbers of the maps that its instructions load, some more than once.
    pub fn maps(&self) -> impl Iterator<Item = u32> + '_ {
        const WIDE_LOAD: u8 = 0x18;
        let instructions = self.instructions.0.as_chunks::<{ Self::INSTRUCTION }>();
        let instructions = instructions.0.iter();
        instructions.filter_map(|&[code, registers, _, _, number @ ..]| {
            let is_of_map = code == WIDE_LOAD && matches!(registers >> 4, 1 | 2);
            is_of_map.then_some(u32::from_ne_bytes(number))
        })
    }
}
