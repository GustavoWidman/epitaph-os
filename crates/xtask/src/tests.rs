use crate::commands::{test_boot, test_exception, test_memory, test_mmu, ExceptionCase};
use crate::platform::Target;

pub(crate) fn run(filters: &[String], list: bool) -> Result<(), String> {
    let tests = catalog();

    if list {
        for test in &tests {
            println!("{}", test.id);
        }
        return Ok(());
    }

    let selected = select_tests(&tests, filters)?;
    let total = selected.len();
    println!("running {total} test(s)");

    for test in selected {
        println!("test {}", test.id);
        (test.run)()?;
        println!("ok {}", test.id);
    }

    println!("ok {total} test(s)");
    Ok(())
}

pub(crate) fn run_boot_alias(target: Target) -> Result<(), String> {
    run(&[format!("boot::{}", target.as_str())], false)
}

struct TestCase {
    id: &'static str,
    run: fn() -> Result<(), String>,
}

fn catalog() -> Vec<TestCase> {
    vec![
        TestCase {
            id: "boot::x86_64",
            run: test_boot_x86_64,
        },
        TestCase {
            id: "boot::aarch64",
            run: test_boot_aarch64,
        },
        TestCase {
            id: "memory::x86_64",
            run: test_memory_x86_64,
        },
        TestCase {
            id: "memory::aarch64",
            run: test_memory_aarch64,
        },
        TestCase {
            id: "mmu::x86_64",
            run: test_mmu_x86_64,
        },
        TestCase {
            id: "mmu::aarch64",
            run: test_mmu_aarch64,
        },
        exception_test_case(
            ExceptionCase::BREAKPOINT_X86_64,
            test_exception_breakpoint_x86_64_case,
        ),
        exception_test_case(
            ExceptionCase::BREAKPOINT_AARCH64,
            test_exception_breakpoint_aarch64_case,
        ),
        exception_test_case(
            ExceptionCase::PAGE_FAULT_X86_64,
            test_exception_page_fault_x86_64_case,
        ),
        exception_test_case(
            ExceptionCase::PAGE_FAULT_AARCH64,
            test_exception_page_fault_aarch64_case,
        ),
        exception_test_case(
            ExceptionCase::UNDEFINED_INSTRUCTION_X86_64,
            test_exception_undefined_instruction_x86_64_case,
        ),
        exception_test_case(
            ExceptionCase::UNDEFINED_INSTRUCTION_AARCH64,
            test_exception_undefined_instruction_aarch64_case,
        ),
    ]
}

const fn exception_test_case(id: ExceptionCase, run: fn() -> Result<(), String>) -> TestCase {
    TestCase { id: id.id, run }
}

fn select_tests<'a>(
    tests: &'a [TestCase],
    filters: &[String],
) -> Result<Vec<&'a TestCase>, String> {
    if filters.is_empty() {
        return Ok(tests.iter().collect());
    }

    let mut selected = Vec::new();
    for test in tests {
        if filters.iter().any(|filter| matches_filter(test.id, filter)) {
            selected.push(test);
        }
    }

    if selected.is_empty() {
        Err(format!("no tests matched filters: {}", filters.join(", ")))
    } else {
        Ok(selected)
    }
}

fn matches_filter(test_id: &str, filter: &str) -> bool {
    if test_id == filter || test_id.starts_with(&format!("{filter}::")) {
        return true;
    }

    if filter.contains("::") {
        return false;
    }

    test_id.split("::").any(|segment| segment == filter)
}

fn test_boot_x86_64() -> Result<(), String> {
    test_boot(Target::X86_64)
}

fn test_boot_aarch64() -> Result<(), String> {
    test_boot(Target::Aarch64)
}

fn test_memory_x86_64() -> Result<(), String> {
    test_memory(Target::X86_64)
}

fn test_memory_aarch64() -> Result<(), String> {
    test_memory(Target::Aarch64)
}

fn test_mmu_x86_64() -> Result<(), String> {
    test_mmu(Target::X86_64)
}

fn test_mmu_aarch64() -> Result<(), String> {
    test_mmu(Target::Aarch64)
}

fn test_exception_breakpoint_x86_64_case() -> Result<(), String> {
    test_exception(ExceptionCase::BREAKPOINT_X86_64)
}

fn test_exception_breakpoint_aarch64_case() -> Result<(), String> {
    test_exception(ExceptionCase::BREAKPOINT_AARCH64)
}

fn test_exception_page_fault_x86_64_case() -> Result<(), String> {
    test_exception(ExceptionCase::PAGE_FAULT_X86_64)
}

fn test_exception_page_fault_aarch64_case() -> Result<(), String> {
    test_exception(ExceptionCase::PAGE_FAULT_AARCH64)
}

fn test_exception_undefined_instruction_x86_64_case() -> Result<(), String> {
    test_exception(ExceptionCase::UNDEFINED_INSTRUCTION_X86_64)
}

fn test_exception_undefined_instruction_aarch64_case() -> Result<(), String> {
    test_exception(ExceptionCase::UNDEFINED_INSTRUCTION_AARCH64)
}
