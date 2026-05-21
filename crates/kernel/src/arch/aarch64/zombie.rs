use crate::arch::contract;

use super::Arch;

impl contract::zombie::Zombie for Arch {
    fn install() {
        install()
    }

    fn exec(bytes: &[u8]) -> crate::zombie::TrapReply {
        exec(bytes)
    }
}

fn install() {}

fn exec(_bytes: &[u8]) -> crate::zombie::TrapReply {
    crate::zombie::TrapReply::new(3, crate::exception::ExceptionKind::Unknown, 0, None, 0)
}
