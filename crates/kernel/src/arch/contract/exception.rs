use crate::exception::ExceptionKind;

pub trait ExceptionClassifier {
    type Code: Copy;

    fn classify_exception(code: Self::Code) -> ExceptionKind;
}

pub fn classify<C>(code: C::Code) -> ExceptionKind
where
    C: ExceptionClassifier,
{
    C::classify_exception(code)
}
