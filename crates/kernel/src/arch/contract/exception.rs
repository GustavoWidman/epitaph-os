use crate::exception::{ExceptionContext, ExceptionKind, ExceptionSink};

pub trait ExceptionClassifier {
    type Code: Copy;

    fn classify_exception(code: Self::Code) -> ExceptionKind;
}

pub trait ExceptionSelfTest {
    fn exception_self_test() -> !;
}

pub fn classify<C>(code: C::Code) -> ExceptionKind
where
    C: ExceptionClassifier,
{
    C::classify_exception(code)
}

pub fn exception_self_test<C>() -> !
where
    C: ExceptionSelfTest,
{
    C::exception_self_test()
}

pub fn run_self_test<C>(code: C::Code, instruction_pointer: usize) -> !
where
    C: ExceptionClassifier,
{
    let sink = crate::exception::serial_exception_sink();
    let mut context = ExceptionContext::new(C::classify_exception(code));
    context.instruction_pointer = Some(instruction_pointer);
    sink.handle(&context)
}
