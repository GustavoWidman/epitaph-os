pub trait Cpu {
    fn halt() -> !;
}

pub fn halt<C>() -> !
where
    C: Cpu,
{
    C::halt()
}
