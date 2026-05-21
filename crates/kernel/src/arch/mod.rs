pub(crate) mod contract;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::{arch_entry, halt};
#[cfg(target_arch = "x86_64")]
pub use x86_64::{arch_entry, halt};

#[cfg(target_arch = "aarch64")]
pub(crate) fn install_exception_handlers() {}
#[cfg(target_arch = "x86_64")]
pub(crate) fn install_exception_handlers() {
    x86_64::install_exception_handlers()
}

#[cfg(all(target_arch = "aarch64", feature = "gdbstub-breakpoint-test"))]
pub(crate) fn run_gdbstub_breakpoint_test() -> ! {
    halt()
}
#[cfg(all(target_arch = "x86_64", feature = "gdbstub-breakpoint-test"))]
pub(crate) fn run_gdbstub_breakpoint_test() -> ! {
    x86_64::run_gdbstub_breakpoint_test()
}

#[cfg(target_arch = "aarch64")]
type Arch = aarch64::Arch;
#[cfg(target_arch = "x86_64")]
type Arch = x86_64::Arch;

pub(crate) mod serial {
    pub(crate) fn write_byte(byte: u8) {
        super::contract::serial::write_byte::<super::Arch>(byte)
    }

    pub(crate) fn write_str(message: &str) {
        super::contract::serial::write_str::<super::Arch>(message)
    }

    #[cfg(feature = "zombie-test")]
    pub(crate) fn read_byte() -> Option<u8> {
        super::contract::serial::read_byte::<super::Arch>()
    }
}

#[cfg(feature = "zombie-test")]
pub(crate) mod zombie {
    pub(crate) fn install() {
        super::contract::zombie::install::<super::Arch>()
    }

    pub(crate) fn exec(bytes: &[u8]) -> crate::zombie::TrapReply {
        super::contract::zombie::exec::<super::Arch>(bytes)
    }
}
