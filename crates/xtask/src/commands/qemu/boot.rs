use std::path::Path;
use std::process::{Child, Stdio};
use std::thread;
use std::time::Instant;

use super::command::{boot_timeout, prepare_firmware_vars, prepare_runtime_image, qemu_command};
use crate::commands::image::image_with_features;
use crate::platform::Target;

pub(crate) const MARKER_CASES: &[BootMarkerCase] = &[
    BootMarkerCase::BOOT_X86_64,
    BootMarkerCase::BOOT_AARCH64,
    BootMarkerCase::MEMORY_X86_64,
    BootMarkerCase::MEMORY_AARCH64,
    BootMarkerCase::MMU_X86_64,
    BootMarkerCase::MMU_AARCH64,
    BootMarkerCase::VM_TABLES_X86_64,
    BootMarkerCase::VM_TABLES_AARCH64,
    BootMarkerCase::PAGE_TABLES_X86_64,
    BootMarkerCase::PAGE_TABLES_AARCH64,
    BootMarkerCase::SCRATCH_MAPPING_X86_64,
    BootMarkerCase::SCRATCH_MAPPING_AARCH64,
    BootMarkerCase::ALLOC_X86_64,
    BootMarkerCase::ALLOC_AARCH64,
    BootMarkerCase::ALLOC_STATS_X86_64,
    BootMarkerCase::ALLOC_STATS_AARCH64,
];

#[derive(Clone, Copy)]
pub(crate) struct BootMarkerCase {
    pub id: &'static str,
    pub target: Target,
    marker: Marker,
}

#[derive(Clone, Copy)]
enum Marker {
    Text(&'static str),
    PageTables,
    AllocStats,
}

const NO_FEATURES: &[&str] = &[];
const KTEST_FEATURES: &[&str] = &["ktest"];

impl BootMarkerCase {
    fn features(self) -> &'static [&'static str] {
        match self.id {
            "boot::x86_64" | "boot::aarch64" => NO_FEATURES,
            "memory::x86_64"
            | "memory::aarch64"
            | "mmu::x86_64"
            | "mmu::aarch64"
            | "vm_tables::x86_64"
            | "vm_tables::aarch64"
            | "page_tables::x86_64"
            | "page_tables::aarch64"
            | "scratch_mapping::x86_64"
            | "scratch_mapping::aarch64"
            | "alloc::x86_64"
            | "alloc::aarch64"
            | "alloc_stats::x86_64"
            | "alloc_stats::aarch64" => KTEST_FEATURES,
            _ => NO_FEATURES,
        }
    }

    pub(crate) const BOOT_X86_64: Self = Self {
        id: "boot::x86_64",
        target: Target::X86_64,
        marker: Marker::Text("Epitaph kernel entered"),
    };

    pub(crate) const BOOT_AARCH64: Self = Self {
        id: "boot::aarch64",
        target: Target::Aarch64,
        marker: Marker::Text("Epitaph kernel entered"),
    };

    pub(crate) const MEMORY_X86_64: Self = Self {
        id: "memory::x86_64",
        target: Target::X86_64,
        marker: Marker::Text("Epitaph pmm smoke free=ok"),
    };

    pub(crate) const MEMORY_AARCH64: Self = Self {
        id: "memory::aarch64",
        target: Target::Aarch64,
        marker: Marker::Text("Epitaph pmm smoke free=ok"),
    };

    pub(crate) const MMU_X86_64: Self = Self {
        id: "mmu::x86_64",
        target: Target::X86_64,
        marker: Marker::Text("Epitaph mmu smoke introspect=ok"),
    };

    pub(crate) const MMU_AARCH64: Self = Self {
        id: "mmu::aarch64",
        target: Target::Aarch64,
        marker: Marker::Text("Epitaph mmu smoke introspect=ok"),
    };

    pub(crate) const VM_TABLES_X86_64: Self = Self {
        id: "vm_tables::x86_64",
        target: Target::X86_64,
        marker: Marker::Text("Epitaph vm tables introspect=ok"),
    };

    pub(crate) const VM_TABLES_AARCH64: Self = Self {
        id: "vm_tables::aarch64",
        target: Target::Aarch64,
        marker: Marker::Text("Epitaph vm tables introspect=ok"),
    };

    pub(crate) const PAGE_TABLES_X86_64: Self = Self {
        id: "page_tables::x86_64",
        target: Target::X86_64,
        marker: Marker::PageTables,
    };

    pub(crate) const PAGE_TABLES_AARCH64: Self = Self {
        id: "page_tables::aarch64",
        target: Target::Aarch64,
        marker: Marker::PageTables,
    };

    pub(crate) const SCRATCH_MAPPING_X86_64: Self = Self {
        id: "scratch_mapping::x86_64",
        target: Target::X86_64,
        marker: Marker::Text("Epitaph scratch mapping smoke write=ok"),
    };

    pub(crate) const SCRATCH_MAPPING_AARCH64: Self = Self {
        id: "scratch_mapping::aarch64",
        target: Target::Aarch64,
        marker: Marker::Text("Epitaph scratch mapping smoke write=ok"),
    };

    pub(crate) const ALLOC_X86_64: Self = Self {
        id: "alloc::x86_64",
        target: Target::X86_64,
        marker: Marker::Text("Epitaph alloc smoke vec=ok"),
    };

    pub(crate) const ALLOC_AARCH64: Self = Self {
        id: "alloc::aarch64",
        target: Target::Aarch64,
        marker: Marker::Text("Epitaph alloc smoke vec=ok"),
    };

    pub(crate) const ALLOC_STATS_X86_64: Self = Self {
        id: "alloc_stats::x86_64",
        target: Target::X86_64,
        marker: Marker::AllocStats,
    };

    pub(crate) const ALLOC_STATS_AARCH64: Self = Self {
        id: "alloc_stats::aarch64",
        target: Target::Aarch64,
        marker: Marker::AllocStats,
    };
}

pub(super) fn test_marker_case(case: BootMarkerCase) -> Result<(), String> {
    let image_path = case.target.image_path();
    image_with_features(case.target, image_path.clone(), case.features())?;
    test_qemu_image_marker(case.target, &image_path, case.marker)
}

fn test_qemu_image_marker(
    target: Target,
    image_path: &Path,
    expected: Marker,
) -> Result<(), String> {
    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, image_path)?;
    let mut command = qemu_command(target, &firmware_vars, &runtime_image)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu marker test for {}: {err}",
            target.as_str()
        )
    })?;

    wait_for_marker(child, boot_timeout(), expected)
}

fn wait_for_marker(
    mut child: Child,
    timeout: std::time::Duration,
    expected: Marker,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;

    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|err| format!("failed to poll qemu process: {err}"))?
        {
            let output = child
                .wait_with_output()
                .map_err(|err| format!("failed to collect qemu output: {err}"))?;
            let text = qemu_output_text(&output.stdout, &output.stderr);
            return if expected.matches(&text) {
                Ok(())
            } else {
                Err(format!(
                    "qemu exited with {status} before marker {}\n{text}",
                    expected.description()
                ))
            };
        }

        if Instant::now() >= deadline {
            child
                .kill()
                .map_err(|err| format!("failed to stop qemu after timeout: {err}"))?;
            let output = child
                .wait_with_output()
                .map_err(|err| format!("failed to collect qemu output: {err}"))?;
            let text = qemu_output_text(&output.stdout, &output.stderr);
            return if expected.matches(&text) {
                println!("qemu marker test observed {}", expected.description());
                Ok(())
            } else {
                Err(format!(
                    "qemu marker test timed out before marker {}\n{text}",
                    expected.description()
                ))
            };
        }

        thread::sleep(std::time::Duration::from_millis(100));
    }
}

impl Marker {
    fn matches(self, text: &str) -> bool {
        match self {
            Self::Text(expected) => text.contains(expected),
            Self::PageTables => text.lines().any(page_tables_marker_matches),
            Self::AllocStats => text.lines().any(alloc_stats_marker_matches),
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Text(expected) => expected,
            Self::PageTables => "Epitaph page tables ownership=kernel-owned pages>1 mutate=refused",
            Self::AllocStats => {
                "Epitaph alloc stats mapped_pages>0 slab_runs>0 large_reuse=ok small_reuse=ok"
            }
        }
    }
}

fn page_tables_marker_matches(line: &str) -> bool {
    let Some(pages) = line
        .strip_prefix("Epitaph page tables ownership=kernel-owned pages=")
        .and_then(|line| line.strip_suffix(" mutate=refused"))
    else {
        return false;
    };

    pages.parse::<usize>().is_ok_and(|pages| pages > 1)
}

fn alloc_stats_marker_matches(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("Epitaph alloc stats ") else {
        return false;
    };

    let mut mapped_pages = None;
    let mut free_blocks = None;
    let mut slab_runs = None;
    let mut large_reuse = None;
    let mut small_reuse = None;
    for field in rest.split(' ') {
        let Some((name, value)) = field.split_once('=') else {
            return false;
        };
        match name {
            "mapped_pages" => mapped_pages = value.parse::<usize>().ok(),
            "free_blocks" => free_blocks = value.parse::<usize>().ok(),
            "slab_runs" => slab_runs = value.parse::<usize>().ok(),
            "large_reuse" => large_reuse = Some(value),
            "small_reuse" => small_reuse = Some(value),
            _ => return false,
        }
    }

    mapped_pages.is_some_and(|pages| pages > 0)
        && free_blocks.is_some()
        && slab_runs.is_some_and(|runs| runs > 0)
        && large_reuse == Some("ok")
        && small_reuse == Some("ok")
}

fn qemu_output_text(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(stderr));
    text
}
