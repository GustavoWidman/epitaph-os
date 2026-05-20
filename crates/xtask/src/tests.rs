use crate::commands::{
    test_boot, test_exception, test_zombie_exec_breakpoint, test_zombie_named_call,
};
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

pub(crate) fn run_exception_alias(target: Target) -> Result<(), String> {
    run(&[format!("exception::{}", target.as_str())], false)
}

pub(crate) fn run_zombie_alias(target: Target) -> Result<(), String> {
    run(&[format!("zombie::named-call::{}", target.as_str())], false)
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
            id: "exception::x86_64",
            run: test_exception_x86_64,
        },
        TestCase {
            id: "zombie::named-call::x86_64",
            run: test_zombie_named_call_x86_64_case,
        },
        TestCase {
            id: "zombie::named-call::aarch64",
            run: test_zombie_named_call_aarch64_case,
        },
        TestCase {
            id: "zombie::exec-breakpoint",
            run: test_zombie_exec_breakpoint_case,
        },
    ]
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

fn test_exception_x86_64() -> Result<(), String> {
    test_exception(Target::X86_64)
}

fn test_zombie_named_call_x86_64_case() -> Result<(), String> {
    test_zombie_named_call(Target::X86_64)
}

fn test_zombie_named_call_aarch64_case() -> Result<(), String> {
    test_zombie_named_call(Target::Aarch64)
}

fn test_zombie_exec_breakpoint_case() -> Result<(), String> {
    test_zombie_exec_breakpoint(Target::X86_64)
}
