use crate::commands::{
    test_exception, test_marker, BootMarkerCase, ExceptionCase, EXCEPTION_CASES, MARKER_CASES,
};
use crate::platform::Target;

pub(crate) fn run(filters: &[String], list: bool) -> Result<(), String> {
    let tests = catalog();

    if list {
        for test in &tests {
            println!("{}", test.id());
        }
        return Ok(());
    }

    let selected = select_tests(&tests, filters)?;
    let total = selected.len();
    println!("running {total} test(s)");

    for test in selected {
        println!("test {}", test.id());
        test.run()?;
        println!("ok {}", test.id());
    }

    println!("ok {total} test(s)");
    Ok(())
}

pub(crate) fn run_boot_alias(target: Target) -> Result<(), String> {
    run(&[format!("boot::{}", target.as_str())], false)
}

#[derive(Clone, Copy)]
struct TestCase {
    kind: TestKind,
}

impl TestCase {
    fn id(self) -> &'static str {
        self.kind.id()
    }

    fn run(self) -> Result<(), String> {
        self.kind.run()
    }
}

#[derive(Clone, Copy)]
enum TestKind {
    Marker(BootMarkerCase),
    Exception(ExceptionCase),
}

impl TestKind {
    fn id(self) -> &'static str {
        match self {
            Self::Marker(case) => case.id,
            Self::Exception(case) => case.id,
        }
    }

    fn run(self) -> Result<(), String> {
        match self {
            Self::Marker(case) => test_marker(case),
            Self::Exception(case) => test_exception(case),
        }
    }
}

fn catalog() -> Vec<TestCase> {
    MARKER_CASES
        .iter()
        .copied()
        .map(TestKind::Marker)
        .chain(EXCEPTION_CASES.iter().copied().map(TestKind::Exception))
        .map(|kind| TestCase { kind })
        .collect()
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
        if filters
            .iter()
            .any(|filter| matches_filter(test.id(), filter))
        {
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
