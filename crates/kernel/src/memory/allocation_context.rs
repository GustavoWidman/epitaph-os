#[cfg(not(test))]
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(test)]
use core::cell::Cell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AllocationContext {
    NormalKernel = 0,
    AllocatorInternal = 1,
    AllocatorGrowth = 2,
    NoKernelLock = 3,
    Bootstrapping = 4,
    PanicOrHalt = 5,
}

impl AllocationContext {
    pub const fn may_acquire_kernel_lock(self) -> bool {
        matches!(
            self,
            Self::NormalKernel | Self::AllocatorGrowth | Self::Bootstrapping
        )
    }

    pub const fn may_allocate_from_global_heap(self) -> bool {
        matches!(self, Self::NormalKernel | Self::Bootstrapping)
    }

    const fn as_u8(self) -> u8 {
        self as u8
    }

    const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::NormalKernel,
            1 => Self::AllocatorInternal,
            2 => Self::AllocatorGrowth,
            3 => Self::NoKernelLock,
            4 => Self::Bootstrapping,
            5 => Self::PanicOrHalt,
            _ => Self::PanicOrHalt,
        }
    }
}

#[cfg(test)]
const INITIAL_CONTEXT: AllocationContext = AllocationContext::NormalKernel;

#[cfg(not(test))]
const INITIAL_CONTEXT: AllocationContext = AllocationContext::Bootstrapping;

#[cfg(not(test))]
static CURRENT_CONTEXT: AtomicU8 = AtomicU8::new(INITIAL_CONTEXT.as_u8());

#[cfg(test)]
std::thread_local! {
    static CURRENT_CONTEXT: Cell<u8> = const { Cell::new(INITIAL_CONTEXT.as_u8()) };
}

pub fn current_context() -> AllocationContext {
    load_context()
}

pub fn enter(context: AllocationContext) -> AllocationContextGuard {
    let previous = load_context();
    store_context(context);
    AllocationContextGuard { previous }
}

pub fn finish_bootstrap() {
    store_context(AllocationContext::NormalKernel);
}

#[cfg(not(test))]
fn load_context() -> AllocationContext {
    AllocationContext::from_u8(CURRENT_CONTEXT.load(Ordering::Relaxed))
}

#[cfg(test)]
fn load_context() -> AllocationContext {
    CURRENT_CONTEXT.with(|context| AllocationContext::from_u8(context.get()))
}

#[cfg(not(test))]
fn store_context(context: AllocationContext) {
    CURRENT_CONTEXT.store(context.as_u8(), Ordering::Relaxed);
}

#[cfg(test)]
fn store_context(context: AllocationContext) {
    CURRENT_CONTEXT.with(|current| current.set(context.as_u8()));
}

pub struct AllocationContextGuard {
    previous: AllocationContext,
}

impl Drop for AllocationContextGuard {
    fn drop(&mut self) {
        store_context(self.previous);
    }
}

#[cfg(test)]
pub(crate) fn with_test_context<R>(f: impl FnOnce() -> R) -> R {
    let _context = enter(AllocationContext::NormalKernel);
    f()
}

#[cfg(test)]
mod tests {
    use super::{current_context, enter, finish_bootstrap, with_test_context, AllocationContext};

    #[test]
    fn default_test_context_is_normal_kernel() {
        with_test_context(|| {
            assert_eq!(current_context(), AllocationContext::NormalKernel);
        });
    }

    #[test]
    fn guard_restores_previous_context() {
        with_test_context(|| {
            let previous = current_context();
            {
                let _guard = enter(AllocationContext::NoKernelLock);
                assert_eq!(current_context(), AllocationContext::NoKernelLock);
            }

            assert_eq!(current_context(), previous);
        });
    }

    #[test]
    fn nested_guards_restore_outer_then_previous_context() {
        with_test_context(|| {
            let previous = current_context();
            let outer = enter(AllocationContext::AllocatorGrowth);
            assert_eq!(current_context(), AllocationContext::AllocatorGrowth);
            {
                let _inner = enter(AllocationContext::NoKernelLock);
                assert_eq!(current_context(), AllocationContext::NoKernelLock);
            }
            assert_eq!(current_context(), AllocationContext::AllocatorGrowth);
            drop(outer);
            assert_eq!(current_context(), previous);
        });
    }

    #[test]
    fn finish_bootstrap_sets_normal_kernel() {
        with_test_context(|| {
            {
                let _guard = enter(AllocationContext::Bootstrapping);
                assert_eq!(current_context(), AllocationContext::Bootstrapping);
            }

            finish_bootstrap();
            assert_eq!(current_context(), AllocationContext::NormalKernel);
        });
    }

    #[test]
    fn allocator_growth_may_acquire_kernel_lock_without_heap_recursion() {
        with_test_context(|| {
            let _guard = enter(AllocationContext::AllocatorGrowth);

            assert!(current_context().may_acquire_kernel_lock());
            assert!(!current_context().may_allocate_from_global_heap());
        });
    }

    #[test]
    fn context_predicates_match_expected_truth_table() {
        let cases = [
            (AllocationContext::NormalKernel, true, true),
            (AllocationContext::AllocatorInternal, false, false),
            (AllocationContext::AllocatorGrowth, true, false),
            (AllocationContext::NoKernelLock, false, false),
            (AllocationContext::Bootstrapping, true, true),
            (AllocationContext::PanicOrHalt, false, false),
        ];

        for (context, may_lock, may_alloc) in cases {
            assert_eq!(context.may_acquire_kernel_lock(), may_lock, "{context:?}");
            assert_eq!(
                context.may_allocate_from_global_heap(),
                may_alloc,
                "{context:?}"
            );
        }
    }
}
