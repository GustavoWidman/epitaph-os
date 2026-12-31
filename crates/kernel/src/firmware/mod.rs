//! The firmware's runtime services: its variables and its clock.
//!
//! A service runs in an address space of its own, which has the ranges that
//! the firmware keeps at their physical addresses, and the kernel's half, so
//! that it reaches its arguments. A thread makes all calls, one at a time, as
//! the firmware asks. Whoever wants one sleeps meanwhile. The thread starts
//! and the address space is made with the first call.

mod call;
pub mod crash;

use alloc::{format, string::String, vec::Vec};

use efi::{
    table::{self, Configuration, RuntimeServices, Supported, SystemTable},
    variable::{leaves, Variable, BOOT_ACCESS, NAME_BYTES, NON_VOLATILE, RESERVE, RUNTIME_ACCESS},
    Guid, Status, Time,
};
use epitaph_boot::{memory_type_is_ram, BootInfo, EfiMemoryDescriptor};
use spin::Once;

#[cfg(feature = "ktest")]
pub(crate) use self::call::mend;
pub(crate) use self::call::{fault, makes_last_calls, overdue};
use crate::{
    cmdline, log,
    mm::{self, PhysAddr},
};

/// More tables than any firmware names.
const MOST_TABLES: u64 = 256;

static FIRMWARE: Once<Firmware> = Once::new();

struct Firmware {
    #[cfg(target_arch = "x86_64")]
    system: SystemTable,
    /// The tables that its configuration names.
    tables: Vec<Configuration>,
    services: RuntimeServices,
    supported: Supported,
    /// The ranges that the firmware keeps, and its table of what it does with
    /// their parts.
    ranges: Vec<EfiMemoryDescriptor>,
    attributes: &'static [u8],
}

/// Remembers where the services are. Calls none.
pub fn init(boot_info: &BootInfo) {
    let map = || mm::memory_map(boot_info);
    let system = boot_info.efi_system_table;
    let Some(system) = read::<SystemTable>(map(), system).filter(SystemTable::is_valid) else {
        return;
    };
    let Some(services) =
        read::<RuntimeServices>(map(), system.runtime).filter(RuntimeServices::is_valid)
    else {
        return;
    };
    let ranges = map().filter(EfiMemoryDescriptor::is_runtime).collect();
    let supported = match is_off() {
        true => 0,
        false => boot_info.efi_supported as u32,
    };
    let attributes = match boot_info.efi_attributes_phys {
        0 => &[],
        // SAFETY: the loader left that many bytes there, in frames that the
        // allocator never gets.
        phys => unsafe {
            core::slice::from_raw_parts(
                PhysAddr::new(phys).to_virt().as_ptr(),
                boot_info.efi_attributes_len as usize,
            )
        },
    };
    let place = |index| system.configuration + index * size_of::<Configuration>() as u64;
    let tables = (0..system.entries.min(MOST_TABLES)).map_while(|index| read(map(), place(index)));
    FIRMWARE.call_once(|| Firmware {
        #[cfg(target_arch = "x86_64")]
        system,
        tables: tables.collect(),
        services,
        supported: Supported(supported),
        ranges,
        attributes,
    });
}

/// Whether the command line turns the services off, as Linux takes it.
fn is_off() -> bool {
    cmdline::options().any(|option| option == "noefi")
        || cmdline::value("efi").is_some_and(|value| value.split(',').any(|one| one == "noruntime"))
}

/// Reads what the firmware has at `phys`, if that is memory.
fn read<T: Copy>(mut map: impl Iterator<Item = EfiMemoryDescriptor>, phys: u64) -> Option<T> {
    let end = phys.checked_add(size_of::<T>() as u64)?;
    map.any(|range| {
        memory_type_is_ram(range.memory_type) && range.physical_start <= phys && end <= range.end()
    })
    .then(|| {
        // SAFETY: the direct map has all memory, and the tables of UEFI are
        // made of numbers alone.
        unsafe { PhysAddr::new(phys).to_virt().as_ptr::<T>().read_unaligned() }
    })
}

/// Whether the machine started through UEFI.
pub fn is_there() -> bool {
    FIRMWARE.is_completed()
}

/// The table that leads to all others.
#[cfg(target_arch = "x86_64")]
pub fn system() -> Option<&'static SystemTable> {
    FIRMWARE.get().map(|firmware| &firmware.system)
}

/// Where the tables of ACPI and SMBIOS are, for programs that look for them.
/// The newer of two comes first, as they take the first that they know.
pub fn tables() -> String {
    let known = [
        ("ACPI20", table::ACPI_20),
        ("ACPI", table::ACPI),
        ("SMBIOS3", table::SMBIOS_3),
        ("SMBIOS", table::SMBIOS),
    ];
    let mut text = String::new();
    for (name, guid) in known {
        let mut tables = FIRMWARE.get().into_iter().flat_map(|all| &all.tables);
        if let Some(table) = tables.find(|table| table.guid == guid) {
            text.push_str(&format!("{name}={:#x}\n", table.address));
        }
    }
    text
}

/// Whether all of `services` may be called.
pub fn supports(services: Supported) -> bool {
    FIRMWARE
        .get()
        .is_some_and(|firmware| firmware.supported.contains(services))
}

/// Calls the service that `address` picks with `arguments`.
///
/// # Safety
///
/// `arguments` are what the service takes.
unsafe fn ask(
    service: Supported,
    address: impl FnOnce(&RuntimeServices) -> u64,
    arguments: [u64; 5],
) -> Result<(), Status> {
    let firmware = FIRMWARE.get().ok_or(Status::UNSUPPORTED)?;
    let address = address(&firmware.services);
    if !firmware.supported.contains(service) || address == 0 {
        return Err(Status::UNSUPPORTED);
    }
    // SAFETY: the caller's.
    match unsafe { call::make(address, arguments) } {
        Status::SUCCESS => Ok(()),
        status => Err(status),
    }
}

/// Has the firmware run what is at `address` as the last call of a machine
/// that stops, for a test. It has `patience` to return.
#[cfg(feature = "ktest")]
pub(crate) fn run_last(address: u64, patience: core::time::Duration) -> Status {
    use crate::arch::{Arch, Cpu, CurrentArch};

    let enabled = CurrentArch::cpu().disable_interrupts();
    let mut status = Status::SUCCESS;
    call::until(crate::time::now() + patience, || {
        // SAFETY: nothing is there that takes arguments, and no program runs
        // beside the tests.
        status = unsafe { call::make_last(address, [0; 5]) };
    });
    CurrentArch::cpu().restore_interrupts(enabled);
    status
}

/// Has the firmware run what is at `address`, for a test.
#[cfg(feature = "ktest")]
pub(crate) fn run(address: u64) -> Result<(), Status> {
    // SAFETY: nothing is there that takes arguments.
    unsafe { ask(Supported::GET_TIME, |_| address, [0; 5]) }
}

/// What the firmware's clock shows.
pub fn time() -> Result<Time, Status> {
    let mut time = Time::default();
    // SAFETY: a time to write, and none of the clock's capabilities.
    unsafe {
        ask(
            Supported::GET_TIME,
            |services| services.get_time,
            [(&raw mut time).addr() as u64, 0, 0, 0, 0],
        )?;
    }
    Ok(time)
}

/// Sets the firmware's clock.
pub fn set_time(time: &Time) -> Result<(), Status> {
    // SAFETY: a time to read.
    unsafe {
        ask(
            Supported::SET_TIME,
            |services| services.set_time,
            [(&raw const *time).addr() as u64, 0, 0, 0, 0],
        )
    }
}

/// What the firmware is to do with a machine that stops.
#[derive(Clone, Copy, Debug)]
pub enum Reset {
    Cold = 0,
    Shutdown = 2,
}

/// Has the firmware reset the machine or turn it off. Returns if it cannot.
pub fn reset(how: Reset) {
    let Some(firmware) = FIRMWARE.get() else {
        return;
    };
    let service = firmware.services.reset_system;
    if !firmware.supported.contains(Supported::RESET_SYSTEM) || service == 0 {
        return;
    }
    log!(Info, "efi: the firmware stops the machine: {how:?}");
    // SAFETY: how to reset, no failure, and no data to say why. The machine
    // stops, so no program goes on here.
    let status = unsafe { call::make_last(service, [how as u64, 0, 0, 0, 0]) };
    log!(
        Error,
        "efi: the machine still runs after ResetSystem: {status:?}"
    );
}

/// Puts the variable that follows `last` in its place, or the first if its
/// name is empty. After the last one the status is `NOT_FOUND`.
pub fn next_variable(last: &mut Variable) -> Result<(), Status> {
    let mut units = (NAME_BYTES / 2).max(last.name.len());
    loop {
        last.name.resize(units, 0);
        let mut size = units as u64 * 2;
        // SAFETY: a name with the room that `size` tells, and a GUID.
        let result = unsafe {
            ask(
                Supported::GET_NEXT_VARIABLE_NAME,
                |services| services.get_next_variable_name,
                [
                    (&raw mut size).addr() as u64,
                    last.name.as_mut_ptr().addr() as u64,
                    (&raw mut last.vendor).addr() as u64,
                    0,
                    0,
                ],
            )
        };
        match result {
            Err(Status::BUFFER_TOO_SMALL) if size > units as u64 * 2 && size <= LARGEST_NAME => {
                units = size.div_ceil(2) as usize;
            }
            Err(status) => return Err(status),
            Ok(()) => {
                // Some firmware tells a size with more than the name.
                let len = last.text().len();
                last.name.truncate(len);
                last.name.push(0);
                return Ok(());
            }
        }
    }
}

/// More than any name of a file can stand for.
const LARGEST_NAME: u64 = 64 << 10;

/// The attributes and the bytes of `variable`.
pub fn variable(variable: &Variable) -> Result<(u32, Vec<u8>), Status> {
    let mut data = Vec::new();
    loop {
        let (attributes, size, result) = get_variable(variable, &mut data);
        match result {
            Ok(()) => {
                data.truncate(size);
                return Ok((attributes, data));
            }
            // Another program may write it in between.
            Err(Status::BUFFER_TOO_SMALL) if size > data.len() => {
                let more = size - data.len();
                if data.try_reserve_exact(more).is_err() {
                    return Err(Status::OUT_OF_RESOURCES);
                }
                data.resize(size, 0);
            }
            Err(status) => return Err(status),
        }
    }
}

/// How many bytes `variable` has.
pub fn variable_size(variable: &Variable) -> Result<usize, Status> {
    match get_variable(variable, &mut []) {
        (_, size, Ok(()) | Err(Status::BUFFER_TOO_SMALL)) => Ok(size),
        (_, _, Err(status)) => Err(status),
    }
}

/// Reads `variable` to `data`. Returns its attributes and its size too.
fn get_variable(variable: &Variable, data: &mut [u8]) -> (u32, usize, Result<(), Status>) {
    let mut attributes = 0u32;
    let mut size = data.len() as u64;
    // SAFETY: a name with its end, a GUID, a number to write, and the room
    // that `size` tells.
    let result = unsafe {
        ask(
            Supported::GET_VARIABLE,
            |services| services.get_variable,
            [
                variable.name.as_ptr().addr() as u64,
                (&raw const variable.vendor).addr() as u64,
                (&raw mut attributes).addr() as u64,
                (&raw mut size).addr() as u64,
                match data {
                    [] => 0,
                    data => data.as_mut_ptr().addr() as u64,
                },
            ],
        )
    };
    (attributes, size as usize, result)
}

/// Writes `data` to `variable`, with `attributes`. No data deletes the
/// variable.
pub fn set_variable(variable: &Variable, attributes: u32, data: &[u8]) -> Result<(), Status> {
    // SAFETY: a name with its end, a GUID, and as many bytes as it says.
    let result = unsafe {
        ask(
            Supported::SET_VARIABLE,
            |services| services.set_variable,
            [
                variable.name.as_ptr().addr() as u64,
                (&raw const variable.vendor).addr() as u64,
                attributes.into(),
                data.len() as u64,
                match data {
                    [] => 0,
                    data => data.as_ptr().addr() as u64,
                },
            ],
        )
    };
    crash::measure();
    result
}

/// [`set_variable`], if the firmware has enough room left after that.
pub fn store_variable(variable: &Variable, attributes: u32, data: &[u8]) -> Result<(), Status> {
    if cfg!(target_arch = "x86_64") && !data.is_empty() && attributes & NON_VOLATILE != 0 {
        let size = data.len() + variable.text().len() * 2;
        check_room(attributes, size as u64)?;
    }
    set_variable(variable, attributes, data)
}

fn check_room(attributes: u32, size: u64) -> Result<(), Status> {
    /// The most that firmware takes which does not tell its room.
    const UNTOLD: u64 = 64 << 10;
    /// What nobody else calls a variable.
    const NOBODY: Guid = Guid::new("4424ac57-be4b-47dd-9e97-ed50f09f92a9");
    let reserve = variable_reserve();
    let room = match variable_room(attributes) {
        Err(Status::UNSUPPORTED) if size <= UNTOLD => return Ok(()),
        Err(Status::UNSUPPORTED) => return Err(Status::OUT_OF_RESOURCES),
        room => room?,
    };
    if leaves(reserve, room.left, size) {
        return Ok(());
    }
    // Some firmware gives back the room of deleted variables only once it
    // has too little for another, so it is asked to keep more than it can.
    let mut zeros = Vec::new();
    let more = room.left as usize + 1024;
    if zeros.try_reserve_exact(more).is_err() {
        return Err(Status::OUT_OF_RESOURCES);
    }
    zeros.resize(more, 0);
    let dummy = Variable {
        name: "DUMMY\0".encode_utf16().collect(),
        vendor: NOBODY,
    };
    let kept = NON_VOLATILE | BOOT_ACCESS | RUNTIME_ACCESS;
    if set_variable(&dummy, kept, &zeros).is_ok() {
        set_variable(&dummy, kept, &[])?;
    }
    match leaves(reserve, variable_room(attributes)?.left, size) {
        true => Ok(()),
        false => Err(Status::OUT_OF_RESOURCES),
    }
}

/// How many bytes for variables the kernel leaves free.
pub fn variable_reserve() -> u64 {
    let is_kept = cfg!(target_arch = "x86_64")
        && !cmdline::options().any(|option| option == "efi_no_storage_paranoia");
    match is_kept {
        true => RESERVE,
        false => 0,
    }
}

/// The room for variables with the same attributes.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    pub total: u64,
    pub left: u64,
    /// The most that one variable may have.
    pub largest: u64,
}

/// The room for variables that have `attributes`.
pub fn variable_room(attributes: u32) -> Result<Room, Status> {
    let [mut total, mut left, mut largest] = [0u64; 3];
    // SAFETY: three numbers to write.
    unsafe {
        ask(
            Supported::QUERY_VARIABLE_INFO,
            RuntimeServices::query_variable_info,
            [
                attributes.into(),
                (&raw mut total).addr() as u64,
                (&raw mut left).addr() as u64,
                (&raw mut largest).addr() as u64,
                0,
            ],
        )?;
    }
    Ok(Room {
        total,
        left,
        largest,
    })
}
