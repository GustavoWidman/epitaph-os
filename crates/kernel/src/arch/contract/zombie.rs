#![cfg(feature = "zombie-test")]

pub(crate) trait Zombie {
    fn install();
    fn exec(bytes: &[u8]) -> crate::zombie::TrapReply;
}

pub(crate) fn install<Z>()
where
    Z: Zombie,
{
    Z::install()
}

pub(crate) fn exec<Z>(bytes: &[u8]) -> crate::zombie::TrapReply
where
    Z: Zombie,
{
    Z::exec(bytes)
}
