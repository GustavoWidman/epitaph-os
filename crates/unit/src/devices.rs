//! Extended BPF programs (`BPF_PROG_TYPE_CGROUP_DEVICE`) for `DevicePolicy=`
//! and `DeviceAllow=`, matching systemd's `src/core/bpf-devices.c`.

use bpf::device::Instruction;

use crate::config::resources::{DeviceAccess, DeviceFilter, DevicePolicy, DeviceTarget};

/// Maximum Linux kernel device major number (12 bits).
pub const DEVNUM_MAJOR_MAX: u32 = (1 << 12) - 1;
/// Maximum Linux kernel device minor number (20 bits).
pub const DEVNUM_MINOR_MAX: u32 = (1 << 20) - 1;

// `enum bpf_cgroup_dev_ctx` device types.
const DEV_BLOCK: i32 = 1;
const DEV_CHAR: i32 = 2;

// eBPF opcodes used by systemd's device filter programs.
const LDX_MEM_W: u8 = 0x61;
const ALU32_AND_IMM: u8 = 0x54;
const ALU32_RSH_IMM: u8 = 0x74;
const ALU32_MOV_REG: u8 = 0xbc;
const JMP_JNE_REG: u8 = 0x5d;
const JMP_JNE_IMM: u8 = 0x55;
const JMP_JA: u8 = 0x05;
const ALU64_MOV_IMM: u8 = 0xb7;
const JMP_EXIT: u8 = 0x95;

/// The implicit device paths of `DevicePolicy=closed` and `DevicePolicy=auto`
/// with explicit `DeviceAllow=` rules, in systemd's order.
pub const STATIC_NODES: [&str; 9] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
    "/run/systemd/inaccessible/chr",
    "/run/systemd/inaccessible/blk",
];

/// A resolved device node (`stat` result or parsed synthetic path).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceNode {
    pub block: bool,
    pub major: u32,
    pub minor: u32,
}

/// One driver entry from `/proc/devices`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcDevice {
    pub block: bool,
    pub major: u32,
    pub name: String,
}

/// Result of resolving a device path synthetically without `stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyntheticPath {
    /// Synthetic path parsed directly to a device type and numbers.
    Node(DeviceNode),
    /// `/dev/char/` or `/dev/block/` path whose major:minor suffix is malformed.
    Invalid,
    /// Regular device node path; caller must `stat` it.
    Lookup,
}

/// Parses `/proc/devices` into character and block driver entries.
pub fn parse_proc_devices(text: &str) -> Vec<ProcDevice> {
    let mut entries = Vec::new();
    let mut section: Option<bool> = None;
    for line in text.lines() {
        if line == "Character devices:" {
            section = Some(false);
            continue;
        }
        if line == "Block devices:" {
            section = Some(true);
            continue;
        }
        if line.is_empty() {
            section = None;
            continue;
        }
        let Some(block) = section else {
            continue;
        };
        let trimmed = line.trim();
        let Some(split) = trimmed.find(|c: char| c.is_ascii_whitespace()) else {
            continue;
        };
        let (major_text, rest) = trimmed.split_at(split);
        let Ok(major) = major_text.parse::<u32>() else {
            continue;
        };
        if major == 0 {
            continue;
        }
        let name = rest.trim_start();
        entries.push(ProcDevice {
            block,
            major,
            name: name.to_string(),
        });
    }
    entries
}

/// Parses `/dev/block/M:m`, `/dev/char/M:m`, `/run/systemd/inaccessible/chr`,
/// and `/run/systemd/inaccessible/blk` without touching the filesystem,
/// matching systemd's `device_path_parse_major_minor`.
pub fn parse_synthetic_path(path: &str) -> SyntheticPath {
    match path {
        "/run/systemd/inaccessible/chr" => SyntheticPath::Node(DeviceNode {
            block: false,
            major: 0,
            minor: 0,
        }),
        "/run/systemd/inaccessible/blk" => SyntheticPath::Node(DeviceNode {
            block: true,
            major: 0,
            minor: 0,
        }),
        _ => {
            let (block, rest) = if let Some(rest) = path.strip_prefix("/dev/block/") {
                (true, rest)
            } else if let Some(rest) = path.strip_prefix("/dev/char/") {
                (false, rest)
            } else {
                return SyntheticPath::Lookup;
            };
            match parse_devnum(rest) {
                Some((major, minor)) => SyntheticPath::Node(DeviceNode {
                    block,
                    major,
                    minor,
                }),
                None => SyntheticPath::Invalid,
            }
        }
    }
}

fn parse_devnum(text: &str) -> Option<(u32, u32)> {
    let (major, minor) = text.split_once(':')?;
    let major = parse_digits(major).filter(|&value| value <= DEVNUM_MAJOR_MAX)?;
    let minor = parse_digits(minor).filter(|&value| value <= DEVNUM_MINOR_MAX)?;
    Some((major, minor))
}

fn parse_digits(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Builds the cgroup device BPF program for `filter`, resolving `/dev/` paths
/// through `stat` and `char-`/`block-` groups through `proc_devices`.
/// Returns `Ok(None)` when `DevicePolicy=auto` has no `DeviceAllow=` rules.
pub fn build(
    filter: &DeviceFilter,
    proc_devices: &[ProcDevice],
    mut stat: impl FnMut(&str) -> Option<DeviceNode>,
) -> Result<Option<Vec<Instruction>>, &'static str> {
    if !filter.is_active() {
        return Ok(None);
    }

    let mut code = Vec::new();
    let mut pass_jumps = Vec::new();
    let mut any = false;

    if filter.policy == DevicePolicy::Closed || !filter.allow.is_empty() {
        push_preamble(&mut code);
    }

    let allow_static = filter.policy == DevicePolicy::Closed
        || (filter.policy == DevicePolicy::Auto && !filter.allow.is_empty());

    if allow_static {
        for path in STATIC_NODES {
            if let Some(node) = resolve_path(path, &mut stat) {
                emit_device(&mut code, &mut pass_jumps, node, DeviceAccess::ALL);
                any = true;
            }
        }
        // PTS (/dev/pts) devices may be read and written, but not created via mknod.
        let pts_access = DeviceAccess::from_bits(DeviceAccess::READ | DeviceAccess::WRITE);
        if emit_group(
            &mut code,
            &mut pass_jumps,
            false,
            "pts",
            pts_access,
            proc_devices,
        ) {
            any = true;
        }
    }

    // systemd prepends each DeviceAllow= entry onto its linked list and walks
    // from the head when generating instructions.
    for rule in filter.allow.iter().rev() {
        if rule.access.bits() == 0 {
            continue;
        }
        match &rule.target {
            DeviceTarget::Path(path) => {
                if let Some(node) = resolve_path(path, &mut stat) {
                    emit_device(&mut code, &mut pass_jumps, node, rule.access);
                    any = true;
                }
            }
            DeviceTarget::Block(name) => {
                if emit_group(
                    &mut code,
                    &mut pass_jumps,
                    true,
                    name,
                    rule.access,
                    proc_devices,
                ) {
                    any = true;
                }
            }
            DeviceTarget::Char(name) => {
                if emit_group(
                    &mut code,
                    &mut pass_jumps,
                    false,
                    name,
                    rule.access,
                    proc_devices,
                ) {
                    any = true;
                }
            }
        }
    }

    if any {
        code.push(insn(ALU64_MOV_IMM, 0, 0, 0, 0));
        code.push(insn(JMP_JA, 0, 0, 1, 0));
        let pass_target = code.len();
        for at in pass_jumps {
            let offset = i16::try_from(pass_target - at - 1)
                .map_err(|_| "device filter program exceeds jump range")?;
            code[at].offset = offset;
        }
        code.push(insn(ALU64_MOV_IMM, 0, 0, 0, 1));
        code.push(insn(JMP_EXIT, 0, 0, 0, 0));
    } else {
        code.push(insn(ALU64_MOV_IMM, 0, 0, 0, 0));
        code.push(insn(JMP_EXIT, 0, 0, 0, 0));
    }

    Ok(Some(code))
}

fn resolve_path(
    path: &str,
    stat: &mut impl FnMut(&str) -> Option<DeviceNode>,
) -> Option<DeviceNode> {
    match parse_synthetic_path(path) {
        SyntheticPath::Node(node) => Some(node),
        SyntheticPath::Invalid => None,
        SyntheticPath::Lookup => stat(path),
    }
}

fn emit_group(
    code: &mut Vec<Instruction>,
    pass_jumps: &mut Vec<usize>,
    block: bool,
    name: &str,
    access: DeviceAccess,
    proc_devices: &[ProcDevice],
) -> bool {
    if name == "*" {
        emit_class(code, pass_jumps, block, access);
        return true;
    }
    if let Some(major) = parse_digits(name).filter(|&value| value <= DEVNUM_MAJOR_MAX) {
        emit_major(code, pass_jumps, block, major, access);
        return true;
    }
    let mut matched = false;
    for entry in proc_devices {
        if entry.block == block && fnmatch(name, &entry.name) {
            emit_major(code, pass_jumps, block, entry.major, access);
            matched = true;
        }
    }
    matched
}

fn insn(code: u8, to: u8, from: u8, offset: i16, value: i32) -> Instruction {
    Instruction {
        code,
        to,
        from,
        offset,
        value,
    }
}

/// Loads `bpf_cgroup_dev_ctx` fields into r2 (type), r3 (access), r4 (major)
/// and r5 (minor).
fn push_preamble(code: &mut Vec<Instruction>) {
    code.extend([
        insn(LDX_MEM_W, 2, 1, 0, 0),
        insn(ALU32_AND_IMM, 2, 0, 0, 0xffff),
        insn(LDX_MEM_W, 3, 1, 0, 0),
        insn(ALU32_RSH_IMM, 3, 0, 0, 16),
        insn(LDX_MEM_W, 4, 1, 4, 0),
        insn(LDX_MEM_W, 5, 1, 8, 0),
    ]);
}

fn push_access_check(code: &mut Vec<Instruction>, access: DeviceAccess, skip: i16) {
    if !access.is_all() {
        code.extend([
            insn(ALU32_MOV_REG, 1, 3, 0, 0),
            insn(ALU32_AND_IMM, 1, 0, 0, i32::from(access.bits())),
            insn(JMP_JNE_REG, 1, 3, skip, 0),
        ]);
    }
}

fn dev_type(block: bool) -> i32 {
    if block {
        DEV_BLOCK
    } else {
        DEV_CHAR
    }
}

fn emit_device(
    code: &mut Vec<Instruction>,
    pass_jumps: &mut Vec<usize>,
    node: DeviceNode,
    access: DeviceAccess,
) {
    push_access_check(code, access, 4);
    code.extend([
        insn(JMP_JNE_IMM, 2, 0, 3, dev_type(node.block)),
        insn(JMP_JNE_IMM, 4, 0, 2, node.major as i32),
        insn(JMP_JNE_IMM, 5, 0, 1, node.minor as i32),
    ]);
    pass_jumps.push(code.len());
    code.push(insn(JMP_JA, 0, 0, 0, 0));
}

fn emit_major(
    code: &mut Vec<Instruction>,
    pass_jumps: &mut Vec<usize>,
    block: bool,
    major: u32,
    access: DeviceAccess,
) {
    push_access_check(code, access, 3);
    code.extend([
        insn(JMP_JNE_IMM, 2, 0, 2, dev_type(block)),
        insn(JMP_JNE_IMM, 4, 0, 1, major as i32),
    ]);
    pass_jumps.push(code.len());
    code.push(insn(JMP_JA, 0, 0, 0, 0));
}

fn emit_class(
    code: &mut Vec<Instruction>,
    pass_jumps: &mut Vec<usize>,
    block: bool,
    access: DeviceAccess,
) {
    push_access_check(code, access, 2);
    code.push(insn(JMP_JNE_IMM, 2, 0, 1, dev_type(block)));
    pass_jumps.push(code.len());
    code.push(insn(JMP_JA, 0, 0, 0, 0));
}

/// POSIX `fnmatch(pattern, text, 0)`: supports `*`, `?`, `\`, and `[...]`,
/// with no special treatment of `/`.
pub fn fnmatch(pattern: &str, text: &str) -> bool {
    let pat = pattern.as_bytes();
    let txt = text.as_bytes();
    let mut pi = 0;
    let mut ti = 0;
    let mut star_p: Option<usize> = None;
    let mut star_t = 0;

    while ti < txt.len() {
        if pi < pat.len() {
            match pat[pi] {
                b'*' => {
                    star_p = Some(pi);
                    star_t = ti;
                    pi += 1;
                    continue;
                }
                b'?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                b'\\' => {
                    if pi + 1 < pat.len() && pat[pi + 1] == txt[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                b'[' => {
                    if let Some((matched, next_p)) = match_bracket(&pat[pi + 1..], txt[ti]) {
                        if matched {
                            pi = pi + 1 + next_p;
                            ti += 1;
                            continue;
                        }
                    } else if txt[ti] == b'[' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                literal if literal == txt[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_p {
            star_t += 1;
            ti = star_t;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Matches a `[...]` bracket expression starting after `[`. Returns `None` if
/// no closing `]` exists so the caller treats `[` as literal.
fn match_bracket(rest: &[u8], byte: u8) -> Option<(bool, usize)> {
    let mut i = 0;
    let negated = matches!(rest.first(), Some(b'!' | b'^'));
    if negated {
        i += 1;
    }
    let start = i;
    let mut matched = false;
    while i < rest.len() {
        if rest[i] == b']' && i > start {
            return Some((matched ^ negated, i + 1));
        }
        let first = match rest[i] {
            b'\\' if i + 1 < rest.len() => {
                i += 1;
                rest[i]
            }
            ch => ch,
        };
        i += 1;
        if i + 1 < rest.len() && rest[i] == b'-' && rest[i + 1] != b']' {
            i += 1;
            let last = match rest[i] {
                b'\\' if i + 1 < rest.len() => {
                    i += 1;
                    rest[i]
                }
                ch => ch,
            };
            i += 1;
            if first <= byte && byte <= last {
                matched = true;
            }
        } else if byte == first {
            matched = true;
        }
    }
    None
}
