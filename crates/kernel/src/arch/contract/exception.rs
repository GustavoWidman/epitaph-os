use crate::exception::ExceptionKind;

pub trait Exceptions {
    type Code: Copy;

    fn install(self);
    fn classify(self, code: Self::Code) -> ExceptionKind;
}
