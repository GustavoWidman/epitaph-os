//! Armv8.0's floating-point and Advanced SIMD encodings, Arm DDI 0487
//! chapter C4, one table for each encoding class. The names here know
//! nothing about the translator's decoder, so the tests can ask it for
//! every word. The set equals what LLVM 21 disassembles for `+v8a`, less
//! what is unpredictable: a load of one register pair into a single
//! register, and a comparison with zero whose unused Rm is not zero.
//! FEAT_AES, FEAT_SHA1, FEAT_SHA256 and FEAT_PMULL are optional and not
//! part of it, as AT_HWCAP does not announce them.

/// What a word of the set is.
#[derive(Clone, Copy, Debug)]
pub struct Form {
    pub name: &'static str,
    /// The word accesses memory.
    pub memory: bool,
    /// Bits of the word that name a register besides Rd and Rn.
    pub registers: u32,
}

const RM: u32 = 31 << 16;
const RA: u32 = 31 << 10;

fn plain(name: &'static str) -> Option<Form> {
    Some(Form {
        name,
        memory: false,
        registers: 0,
    })
}

fn with_rm(name: &'static str) -> Option<Form> {
    Some(Form {
        name,
        memory: false,
        registers: RM,
    })
}

fn memory(name: &'static str) -> Option<Form> {
    Some(Form {
        name,
        memory: true,
        registers: 0,
    })
}

struct Fields {
    w: u32,
    q: bool,
    u: bool,
    /// Bits 22 and 23. For floating point, bit 23 selects between two
    /// operations and bit 22 between single and double.
    size: u32,
}

impl Fields {
    fn field(&self, start: u32, count: u32) -> u32 {
        (self.w >> start) & ((1 << count) - 1)
    }
    fn bit(&self, n: u32) -> bool {
        self.field(n, 1) != 0
    }
    /// A double occupies a whole vector, so it needs Q.
    fn float_fits(&self) -> bool {
        self.size & 1 == 0 || self.q
    }
    /// A lane of 64 bits needs Q.
    fn lane_fits(&self) -> bool {
        self.size < 3 || self.q
    }
}

/// The form of a word of this set.
pub fn form(w: u32) -> Option<Form> {
    let f = Fields {
        w,
        q: w & (1 << 30) != 0,
        u: w & (1 << 29) != 0,
        size: (w >> 22) & 3,
    };
    if (w >> 25) & 7 == 7 {
        match (w >> 28) & 15 {
            0 | 2 | 4 | 6 => vector(&f),
            1 | 3 | 9 | 11 => floating(&f),
            5 | 7 => scalar(&f),
            _ => None,
        }
    } else if w & 0x0c00_0000 == 0x0c00_0000 || w & 0x0e00_0000 == 0x0c00_0000 {
        load_store(&f)
    } else {
        None
    }
}

fn floating(f: &Fields) -> Option<Form> {
    let w = f.w;
    let wide = f.bit(31);
    let kind = f.size;
    if f.u || f.q {
        return None;
    }
    if f.bit(24) {
        let names = ["fmadd", "fmsub", "fnmadd", "fnmsub"];
        let name = names[(f.field(21, 1) * 2 + f.field(15, 1)) as usize];
        return (!wide && kind < 2).then_some(Form {
            name,
            memory: false,
            registers: RM | RA,
        });
    }
    let (rmode, opcode) = (f.field(19, 2), f.field(16, 3));
    if !f.bit(21) {
        // Conversions with a number of fraction bits.
        let name = match (rmode, opcode) {
            (0, 2) => "scvtf",
            (0, 3) => "ucvtf",
            (3, 0) => "fcvtzs",
            (3, 1) => "fcvtzu",
            _ => return None,
        };
        return (kind < 2 && (wide || f.bit(15))).then(|| plain(name))?;
    }
    if w & 0x0000_fc00 == 0 {
        let name = match opcode {
            0 => ["fcvtns", "fcvtps", "fcvtms", "fcvtzs"][rmode as usize],
            1 => ["fcvtnu", "fcvtpu", "fcvtmu", "fcvtzu"][rmode as usize],
            2 if rmode == 0 => "scvtf",
            3 if rmode == 0 => "ucvtf",
            4 if rmode == 0 => "fcvtas",
            5 if rmode == 0 => "fcvtau",
            6 | 7 => {
                let moves = matches!((wide, kind, rmode), (false, 0, 0) | (true, 1, 0))
                    || (wide, kind, rmode) == (true, 2, 1);
                return moves.then(|| plain("fmov"))?;
            }
            _ => return None,
        };
        return (kind < 2).then(|| plain(name))?;
    }
    if wide {
        return None;
    }
    if f.field(10, 5) == 0b10000 {
        let opcode = f.field(15, 6);
        let name = match (kind, opcode) {
            (0 | 1, 0) => "fmov",
            (0 | 1, 1) => "fabs",
            (0 | 1, 2) => "fneg",
            (0 | 1, 3) => "fsqrt",
            (1 | 3, 4) | (0 | 3, 5) | (0 | 1, 7) => "fcvt",
            (0 | 1, 8) => "frintn",
            (0 | 1, 9) => "frintp",
            (0 | 1, 10) => "frintm",
            (0 | 1, 11) => "frintz",
            (0 | 1, 12) => "frinta",
            (0 | 1, 14) => "frintx",
            (0 | 1, 15) => "frinti",
            _ => return None,
        };
        return plain(name);
    }
    if kind > 1 {
        return None;
    }
    if f.field(10, 4) == 0b1000 {
        let name = match f.field(0, 5) {
            0x00 => return with_rm("fcmp").filter(|_| f.field(14, 2) == 0),
            0x10 => return with_rm("fcmpe").filter(|_| f.field(14, 2) == 0),
            0x08 => "fcmp",
            0x18 => "fcmpe",
            _ => return None,
        };
        // A comparison with zero names no second register.
        return (f.field(14, 2) == 0 && f.field(16, 5) == 0).then(|| plain(name))?;
    }
    if f.field(10, 3) == 0b100 {
        return (f.field(5, 5) == 0).then(|| plain("fmov"))?;
    }
    match f.field(10, 2) {
        1 => with_rm(if f.bit(4) { "fccmpe" } else { "fccmp" }),
        3 => with_rm("fcsel"),
        2 => {
            const NAMES: [&str; 9] = [
                "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul",
            ];
            with_rm(NAMES.get(f.field(12, 4) as usize)?)
        }
        _ => None,
    }
}

fn vector(f: &Fields) -> Option<Form> {
    if f.bit(31) {
        return None;
    }
    if f.bit(24) {
        return if !f.bit(10) {
            by_element(f)
        } else if f.bit(23) {
            None
        } else if f.field(19, 4) == 0 {
            immediate(f)
        } else {
            shift(f)
        };
    }
    if f.bit(21) {
        return match f.field(10, 2) {
            1 | 3 => three_same(f),
            0 => three_different(f),
            _ if f.field(17, 4) == 0 => two_register(f),
            _ if f.field(17, 4) == 8 => across(f),
            _ => None,
        };
    }
    if f.bit(15) {
        return None;
    }
    if f.bit(10) {
        return (f.size == 0).then(|| copy(f))?;
    }
    if f.u {
        // EXT takes an index within the vector it reads.
        return (f.size == 0 && (f.q || !f.bit(14))).then(|| with_rm("ext"))?;
    }
    match f.field(10, 2) {
        0 if f.size == 0 => with_rm(if f.bit(12) { "tbx" } else { "tbl" }),
        2 if f.lane_fits() => {
            let name = match f.field(12, 3) {
                1 => "uzp1",
                2 => "trn1",
                3 => "zip1",
                5 => "uzp2",
                6 => "trn2",
                7 => "zip2",
                _ => return None,
            };
            with_rm(name)
        }
        _ => None,
    }
}

fn pick(u: bool, signed: &'static str, unsigned: &'static str) -> &'static str {
    if u {
        unsigned
    } else {
        signed
    }
}

fn three_same(f: &Fields) -> Option<Form> {
    let opcode = f.field(11, 5);
    let (u, size) = (f.u, f.size);
    if opcode >= 0x18 {
        let name = match (u, f.bit(23), opcode) {
            (false, false, 0x18) => "fmaxnm",
            (false, false, 0x19) => "fmla",
            (false, false, 0x1a) => "fadd",
            (false, false, 0x1b) => "fmulx",
            (false, false, 0x1c) => "fcmeq",
            (false, false, 0x1e) => "fmax",
            (false, false, 0x1f) => "frecps",
            (false, true, 0x18) => "fminnm",
            (false, true, 0x19) => "fmls",
            (false, true, 0x1a) => "fsub",
            (false, true, 0x1e) => "fmin",
            (false, true, 0x1f) => "frsqrts",
            (true, false, 0x18) => "fmaxnmp",
            (true, false, 0x1a) => "faddp",
            (true, false, 0x1b) => "fmul",
            (true, false, 0x1c) => "fcmge",
            (true, false, 0x1d) => "facge",
            (true, false, 0x1e) => "fmaxp",
            (true, false, 0x1f) => "fdiv",
            (true, true, 0x18) => "fminnmp",
            (true, true, 0x1a) => "fabd",
            (true, true, 0x1c) => "fcmgt",
            (true, true, 0x1d) => "facgt",
            (true, true, 0x1e) => "fminp",
            _ => return None,
        };
        return f.float_fits().then(|| with_rm(name))?;
    }
    let bytes = size < 3;
    let any = f.lane_fits();
    let (name, fits) = match opcode {
        0x00 => (pick(u, "shadd", "uhadd"), bytes),
        0x01 => (pick(u, "sqadd", "uqadd"), any),
        0x02 => (pick(u, "srhadd", "urhadd"), bytes),
        0x03 => {
            let names = ["and", "bic", "orr", "orn", "eor", "bsl", "bit", "bif"];
            (names[usize::from(u) * 4 + size as usize], true)
        }
        0x04 => (pick(u, "shsub", "uhsub"), bytes),
        0x05 => (pick(u, "sqsub", "uqsub"), any),
        0x06 => (pick(u, "cmgt", "cmhi"), any),
        0x07 => (pick(u, "cmge", "cmhs"), any),
        0x08 => (pick(u, "sshl", "ushl"), any),
        0x09 => (pick(u, "sqshl", "uqshl"), any),
        0x0a => (pick(u, "srshl", "urshl"), any),
        0x0b => (pick(u, "sqrshl", "uqrshl"), any),
        0x0c => (pick(u, "smax", "umax"), bytes),
        0x0d => (pick(u, "smin", "umin"), bytes),
        0x0e => (pick(u, "sabd", "uabd"), bytes),
        0x0f => (pick(u, "saba", "uaba"), bytes),
        0x10 => (pick(u, "add", "sub"), any),
        0x11 => (pick(u, "cmtst", "cmeq"), any),
        0x12 => (pick(u, "mla", "mls"), bytes),
        0x13 => (pick(u, "mul", "pmul"), bytes && (!u || size == 0)),
        0x14 => (pick(u, "smaxp", "umaxp"), bytes),
        0x15 => (pick(u, "sminp", "uminp"), bytes),
        0x16 => (pick(u, "sqdmulh", "sqrdmulh"), size == 1 || size == 2),
        0x17 => ("addp", !u && any),
        _ => return None,
    };
    fits.then(|| with_rm(name))?
}

fn three_different(f: &Fields) -> Option<Form> {
    let u = f.u;
    let narrow = f.size < 3;
    let doubling = !u && (f.size == 1 || f.size == 2);
    let (name, fits) = match f.field(12, 4) {
        0 => (pick(u, "saddl", "uaddl"), narrow),
        1 => (pick(u, "saddw", "uaddw"), narrow),
        2 => (pick(u, "ssubl", "usubl"), narrow),
        3 => (pick(u, "ssubw", "usubw"), narrow),
        4 => (pick(u, "addhn", "raddhn"), narrow),
        5 => (pick(u, "sabal", "uabal"), narrow),
        6 => (pick(u, "subhn", "rsubhn"), narrow),
        7 => (pick(u, "sabdl", "uabdl"), narrow),
        8 => (pick(u, "smlal", "umlal"), narrow),
        9 => ("sqdmlal", doubling),
        10 => (pick(u, "smlsl", "umlsl"), narrow),
        11 => ("sqdmlsl", doubling),
        12 => (pick(u, "smull", "umull"), narrow),
        13 => ("sqdmull", doubling),
        14 => ("pmull", !u && f.size == 0),
        _ => return None,
    };
    fits.then(|| with_rm(name))?
}

fn two_register(f: &Fields) -> Option<Form> {
    let (u, size, opcode) = (f.u, f.size, f.field(12, 5));
    let (high, double) = (f.bit(23), size & 1 != 0);
    let bytes = size < 3;
    let any = f.lane_fits();
    let float = f.float_fits();
    let (name, fits) = match opcode {
        0x00 => (pick(u, "rev64", "rev32"), size < if u { 2 } else { 3 }),
        0x01 => ("rev16", !u && size == 0),
        0x02 => (pick(u, "saddlp", "uaddlp"), bytes),
        0x03 => (pick(u, "suqadd", "usqadd"), any),
        0x04 => (pick(u, "cls", "clz"), bytes),
        0x05 if !u => ("cnt", size == 0),
        0x05 => (if size == 0 { "not" } else { "rbit" }, size < 2),
        0x06 => (pick(u, "sadalp", "uadalp"), bytes),
        0x07 => (pick(u, "sqabs", "sqneg"), any),
        0x08 => (pick(u, "cmgt", "cmge"), any),
        0x09 => (pick(u, "cmeq", "cmle"), any),
        0x0a => ("cmlt", !u && any),
        0x0b => (pick(u, "abs", "neg"), any),
        0x0c => (pick(u, "fcmgt", "fcmge"), high && float),
        0x0d => (pick(u, "fcmeq", "fcmle"), high && float),
        0x0e => ("fcmlt", !u && high && float),
        0x0f => (pick(u, "fabs", "fneg"), high && float),
        0x12 => (pick(u, "xtn", "sqxtun"), bytes),
        0x13 => ("shll", u && bytes),
        0x14 => (pick(u, "sqxtn", "uqxtn"), bytes),
        0x16 => (pick(u, "fcvtn", "fcvtxn"), !high && (!u || double)),
        0x17 => ("fcvtl", !u && !high),
        0x18 => (
            match (u, high) {
                (false, false) => "frintn",
                (false, true) => "frintp",
                (true, false) => "frinta",
                (true, true) => return None,
            },
            float,
        ),
        0x19 => (
            match (u, high) {
                (false, false) => "frintm",
                (false, true) => "frintz",
                (true, false) => "frintx",
                (true, true) => "frinti",
            },
            float,
        ),
        0x1a if high => (pick(u, "fcvtps", "fcvtpu"), float),
        0x1a => (pick(u, "fcvtns", "fcvtnu"), float),
        0x1b if high => (pick(u, "fcvtzs", "fcvtzu"), float),
        0x1b => (pick(u, "fcvtms", "fcvtmu"), float),
        0x1c if high => (pick(u, "urecpe", "ursqrte"), !double),
        0x1c => (pick(u, "fcvtas", "fcvtau"), float),
        0x1d if high => (pick(u, "frecpe", "frsqrte"), float),
        0x1d => (pick(u, "scvtf", "ucvtf"), float),
        0x1f if high => ("fsqrt", u && float),
        _ => return None,
    };
    fits.then(|| plain(name))?
}

fn across(f: &Fields) -> Option<Form> {
    let u = f.u;
    // Two 32-bit lanes reduce with a pairwise instruction instead.
    let lanes = f.size < 2 || f.size == 2 && f.q;
    let singles = u && f.q && f.size & 1 == 0;
    let (name, fits) = match f.field(12, 5) {
        0x03 => (pick(u, "saddlv", "uaddlv"), lanes),
        0x0a => (pick(u, "smaxv", "umaxv"), lanes),
        0x1a => (pick(u, "sminv", "uminv"), lanes),
        0x1b => ("addv", !u && lanes),
        0x0c if f.bit(23) => ("fminnmv", singles),
        0x0c => ("fmaxnmv", singles),
        0x0f if f.bit(23) => ("fminv", singles),
        0x0f => ("fmaxv", singles),
        _ => return None,
    };
    fits.then(|| plain(name))?
}

/// DUP, INS, SMOV and UMOV. The lowest set bit of imm5 gives the lane size.
fn copy(f: &Fields) -> Option<Form> {
    let size = f.field(16, 5).trailing_zeros();
    if size > 3 {
        return None;
    }
    if f.u {
        return f.q.then(|| plain("ins"))?;
    }
    let (name, fits) = match f.field(11, 4) {
        0 | 1 => ("dup", size < 3 || f.q),
        3 => ("ins", f.q),
        5 => ("smov", size < 2 || size == 2 && f.q),
        7 => ("umov", (size == 3) == f.q),
        _ => return None,
    };
    fits.then(|| plain(name))?
}

fn immediate(f: &Fields) -> Option<Form> {
    if f.bit(11) {
        return None;
    }
    let cmode = f.field(12, 4);
    let name = match (f.u, cmode) {
        (_, 15) if f.u && !f.q => return None,
        (_, 15) => "fmov",
        (_, 14) => "movi",
        (false, 0..=11) if cmode & 1 != 0 => "orr",
        (true, 0..=11) if cmode & 1 != 0 => "bic",
        (false, _) => "movi",
        (true, _) => "mvni",
    };
    plain(name)
}

fn shift(f: &Fields) -> Option<Form> {
    // The highest set bit of immh gives the lane size.
    let size = 31 - f.field(19, 4).leading_zeros();
    let u = f.u;
    let any = size < 3 || f.q;
    let narrow = size < 3;
    let fixed = size == 2 || size == 3 && f.q;
    let (name, fits) = match f.field(11, 5) {
        0x00 => (pick(u, "sshr", "ushr"), any),
        0x02 => (pick(u, "ssra", "usra"), any),
        0x04 => (pick(u, "srshr", "urshr"), any),
        0x06 => (pick(u, "srsra", "ursra"), any),
        0x08 => ("sri", u && any),
        0x0a => (pick(u, "shl", "sli"), any),
        0x0c => ("sqshlu", u && any),
        0x0e => (pick(u, "sqshl", "uqshl"), any),
        0x10 => (pick(u, "shrn", "sqshrun"), narrow),
        0x11 => (pick(u, "rshrn", "sqrshrun"), narrow),
        0x12 => (pick(u, "sqshrn", "uqshrn"), narrow),
        0x13 => (pick(u, "sqrshrn", "uqrshrn"), narrow),
        0x14 => (pick(u, "sshll", "ushll"), narrow),
        0x1c => (pick(u, "scvtf", "ucvtf"), fixed),
        0x1f => (pick(u, "fcvtzs", "fcvtzu"), fixed),
        _ => return None,
    };
    fits.then(|| plain(name))?
}

/// Rm is four bits for halfword elements, as the fifth indexes the lane.
fn element_registers(f: &Fields) -> u32 {
    if f.size == 1 {
        15 << 16
    } else {
        RM
    }
}

fn by_element(f: &Fields) -> Option<Form> {
    let opcode = f.field(12, 4);
    let name = match (f.u, opcode) {
        (false, 1) => "fmla",
        (false, 5) => "fmls",
        (false, 9) => "fmul",
        (true, 9) => "fmulx",
        (false, 2) => "smlal",
        (true, 2) => "umlal",
        (false, 3) => "sqdmlal",
        (false, 6) => "smlsl",
        (true, 6) => "umlsl",
        (false, 7) => "sqdmlsl",
        (false, 8) => "mul",
        (true, 0) => "mla",
        (true, 4) => "mls",
        (false, 10) => "smull",
        (true, 10) => "umull",
        (false, 11) => "sqdmull",
        (false, 12) => "sqdmulh",
        (false, 13) => "sqrdmulh",
        _ => return None,
    };
    let float = matches!(opcode, 1 | 5 | 9);
    let fits = if float {
        // A double takes its index from H alone.
        f.size == 2 || f.size == 3 && f.q && !f.bit(21)
    } else {
        f.size == 1 || f.size == 2
    };
    fits.then_some(Form {
        name,
        memory: false,
        registers: element_registers(f),
    })
}

fn scalar(f: &Fields) -> Option<Form> {
    if !f.q {
        return None;
    }
    if f.bit(24) {
        return if f.bit(31) {
            None
        } else if !f.bit(10) {
            scalar_by_element(f)
        } else if f.bit(23) || f.field(19, 4) == 0 {
            None
        } else {
            scalar_shift(f)
        };
    }
    if f.bit(31) {
        return None;
    }
    if f.bit(21) {
        return match f.field(10, 2) {
            1 | 3 => scalar_three_same(f),
            0 => scalar_three_different(f),
            _ if f.field(17, 4) == 0 => scalar_two_register(f),
            _ if f.field(17, 4) == 8 => scalar_pairwise(f),
            _ => None,
        };
    }
    let lane = f.field(16, 5).trailing_zeros() < 4;
    let duplicate = !f.u && f.size == 0 && f.field(10, 6) == 1 && lane;
    duplicate.then(|| plain("dup"))?
}

fn scalar_three_same(f: &Fields) -> Option<Form> {
    let (u, size, high) = (f.u, f.size, f.bit(23));
    let doubles = size == 3;
    let (name, fits) = match f.field(11, 5) {
        0x01 => (pick(u, "sqadd", "uqadd"), true),
        0x05 => (pick(u, "sqsub", "uqsub"), true),
        0x06 => (pick(u, "cmgt", "cmhi"), doubles),
        0x07 => (pick(u, "cmge", "cmhs"), doubles),
        0x08 => (pick(u, "sshl", "ushl"), doubles),
        0x09 => (pick(u, "sqshl", "uqshl"), true),
        0x0a => (pick(u, "srshl", "urshl"), doubles),
        0x0b => (pick(u, "sqrshl", "uqrshl"), true),
        0x10 => (pick(u, "add", "sub"), doubles),
        0x11 => (pick(u, "cmtst", "cmeq"), doubles),
        0x16 => (pick(u, "sqdmulh", "sqrdmulh"), size == 1 || size == 2),
        0x1a => ("fabd", u && high),
        0x1b => ("fmulx", !u && !high),
        0x1c if u => (if high { "fcmgt" } else { "fcmge" }, true),
        0x1c => ("fcmeq", !high),
        0x1d => (if high { "facgt" } else { "facge" }, u),
        0x1f => (if high { "frsqrts" } else { "frecps" }, !u),
        _ => return None,
    };
    fits.then(|| with_rm(name))?
}

fn scalar_three_different(f: &Fields) -> Option<Form> {
    let name = match f.field(12, 4) {
        9 => "sqdmlal",
        11 => "sqdmlsl",
        13 => "sqdmull",
        _ => return None,
    };
    (!f.u && (f.size == 1 || f.size == 2)).then(|| with_rm(name))?
}

fn scalar_two_register(f: &Fields) -> Option<Form> {
    let (u, size) = (f.u, f.size);
    let (high, double) = (f.bit(23), size & 1 != 0);
    let doubles = size == 3;
    let (name, fits) = match f.field(12, 5) {
        0x03 => (pick(u, "suqadd", "usqadd"), true),
        0x07 => (pick(u, "sqabs", "sqneg"), true),
        0x08 => (pick(u, "cmgt", "cmge"), doubles),
        0x09 => (pick(u, "cmeq", "cmle"), doubles),
        0x0a => ("cmlt", !u && doubles),
        0x0b => (pick(u, "abs", "neg"), doubles),
        0x0c => (pick(u, "fcmgt", "fcmge"), high),
        0x0d => (pick(u, "fcmeq", "fcmle"), high),
        0x0e => ("fcmlt", !u && high),
        0x12 => ("sqxtun", u && size < 3),
        0x14 => (pick(u, "sqxtn", "uqxtn"), size < 3),
        0x16 => ("fcvtxn", u && !high && double),
        0x1a if high => (pick(u, "fcvtps", "fcvtpu"), true),
        0x1a => (pick(u, "fcvtns", "fcvtnu"), true),
        0x1b if high => (pick(u, "fcvtzs", "fcvtzu"), true),
        0x1b => (pick(u, "fcvtms", "fcvtmu"), true),
        0x1c => (pick(u, "fcvtas", "fcvtau"), !high),
        0x1d if high => (pick(u, "frecpe", "frsqrte"), true),
        0x1d => (pick(u, "scvtf", "ucvtf"), true),
        0x1f => ("frecpx", !u && high),
        _ => return None,
    };
    fits.then(|| plain(name))?
}

fn scalar_pairwise(f: &Fields) -> Option<Form> {
    let high = f.bit(23);
    let (name, fits) = match f.field(12, 5) {
        0x1b => ("addp", !f.u && f.size == 3),
        0x0c => (if high { "fminnmp" } else { "fmaxnmp" }, f.u),
        0x0d => ("faddp", f.u && !high),
        0x0f => (if high { "fminp" } else { "fmaxp" }, f.u),
        _ => return None,
    };
    fits.then(|| plain(name))?
}

fn scalar_by_element(f: &Fields) -> Option<Form> {
    let form = by_element(&Fields { q: true, ..*f })?;
    let only_vector = matches!(form.name, "mul" | "mla" | "mls" | "smull" | "umull")
        || matches!(form.name, "smlal" | "umlal" | "smlsl" | "umlsl");
    (!only_vector).then_some(form)
}

fn scalar_shift(f: &Fields) -> Option<Form> {
    let size = 31 - f.field(19, 4).leading_zeros();
    let u = f.u;
    let doubles = size == 3;
    let narrow = size < 3;
    let fixed = size >= 2;
    let (name, fits) = match f.field(11, 5) {
        0x00 => (pick(u, "sshr", "ushr"), doubles),
        0x02 => (pick(u, "ssra", "usra"), doubles),
        0x04 => (pick(u, "srshr", "urshr"), doubles),
        0x06 => (pick(u, "srsra", "ursra"), doubles),
        0x08 => ("sri", u && doubles),
        0x0a => (pick(u, "shl", "sli"), doubles),
        0x0c => ("sqshlu", u),
        0x0e => (pick(u, "sqshl", "uqshl"), true),
        0x10 => ("sqshrun", u && narrow),
        0x11 => ("sqrshrun", u && narrow),
        0x12 => (pick(u, "sqshrn", "uqshrn"), narrow),
        0x13 => (pick(u, "sqrshrn", "uqrshrn"), narrow),
        0x1c => (pick(u, "scvtf", "ucvtf"), fixed),
        0x1f => (pick(u, "fcvtzs", "fcvtzu"), fixed),
        _ => return None,
    };
    fits.then(|| plain(name))?
}

/// The loads and stores with bit 26 set.
fn load_store(f: &Fields) -> Option<Form> {
    if !f.bit(26) {
        return None;
    }
    let size = f.field(30, 2);
    let opc = f.field(22, 2);
    let load = f.bit(22);
    match f.field(27, 3) {
        // LDR and STR of B, H, S, D and Q.
        7 => {
            let fits = opc < 2 || size == 0;
            let addressed = f.bit(24)
                || if f.bit(21) {
                    f.field(10, 2) == 2 && f.bit(14)
                } else {
                    f.field(10, 2) != 2
                };
            (fits && addressed).then(|| memory(if opc & 1 != 0 { "ldr" } else { "str" }))?
        }
        // Pairs. Loading one register twice is unpredictable.
        5 => {
            let fits = size < 3 && !(load && f.field(10, 5) == f.field(0, 5));
            let name = if load { "ldp" } else { "stp" };
            fits.then_some(Form {
                name,
                memory: true,
                registers: RA,
            })
        }
        3 if f.field(24, 2) == 0 => (size < 3).then(|| memory("ldr"))?,
        1 if !f.bit(31) && f.bit(24) => single_structure(f),
        1 if !f.bit(31) => structures(f),
        _ => None,
    }
}

/// LD1 to LD4 and ST1 to ST4 of whole registers.
fn structures(f: &Fields) -> Option<Form> {
    let post = f.bit(23);
    if f.bit(21) || !post && f.field(16, 5) != 0 {
        return None;
    }
    let (load, store, one) = match f.field(12, 4) {
        0 => ("ld4", "st4", false),
        4 => ("ld3", "st3", false),
        8 => ("ld2", "st2", false),
        2 | 6 | 7 | 10 => ("ld1", "st1", true),
        _ => return None,
    };
    let fits = one || f.q || f.field(10, 2) != 3;
    fits.then(|| memory(if f.bit(22) { load } else { store }))?
}

/// LD1 to LD4 and ST1 to ST4 of one lane, and LD1R to LD4R.
fn single_structure(f: &Fields) -> Option<Form> {
    let post = f.bit(23);
    if !post && f.field(16, 5) != 0 {
        return None;
    }
    let (load, s, size) = (f.bit(22), f.bit(12), f.field(10, 2));
    let fits = match f.field(14, 2) {
        0 => true,
        1 => size & 1 == 0,
        2 => size == 0 || size == 1 && !s,
        _ => load && !s,
    };
    let fields = (f.field(13, 1) * 2 + f.field(21, 1)) as usize;
    let names = match (load, f.field(14, 2) == 3) {
        (true, true) => ["ld1r", "ld2r", "ld3r", "ld4r"],
        (true, false) => ["ld1", "ld2", "ld3", "ld4"],
        _ => ["st1", "st2", "st3", "st4"],
    };
    fits.then(|| memory(names[fields]))?
}
