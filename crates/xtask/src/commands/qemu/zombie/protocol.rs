pub(super) const CALL_REPLY_LEN: usize = 13;
pub(super) const TRAP_REPLY_LEN: usize = 23;

const TRAP_FLAG_TRAPPED: u8 = 1 << 0;

pub(super) enum ZombieRequest {
    Call(ZombieCall),
    Exec {
        bytes: Vec<u8>,
        expected: ExpectedTrap,
    },
}

impl ZombieRequest {
    pub(super) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Call(call) => call.encode().to_vec(),
            Self::Exec { bytes, .. } => {
                let mut frame = Vec::with_capacity(6 + bytes.len());
                frame.extend_from_slice(b"EXEC");
                frame.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                frame.extend_from_slice(bytes);
                frame
            }
        }
    }
}

pub(super) struct ZombieCall {
    pub(super) symbol: &'static str,
    pub(super) address: u64,
    pub(super) argc: u8,
    pub(super) args: [u64; 4],
    pub(super) expected_result: u64,
}

impl ZombieCall {
    fn encode(&self) -> [u8; 45] {
        let mut frame = [0u8; 45];
        frame[..4].copy_from_slice(b"CALL");
        frame[4..12].copy_from_slice(&self.address.to_le_bytes());
        frame[12] = self.argc;
        for (index, arg) in self.args.iter().enumerate() {
            let start = 13 + index * 8;
            frame[start..start + 8].copy_from_slice(&arg.to_le_bytes());
        }
        frame
    }
}

pub(super) struct ZombieCallReply {
    pub(super) status: u8,
    pub(super) result: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TrapKind {
    Breakpoint,
    PageFault,
    UndefinedInstruction,
    GeneralProtection,
    DoubleFault,
    Unknown,
}

impl TrapKind {
    pub(super) fn from_code(code: u8) -> Result<Self, String> {
        match code {
            1 => Ok(Self::Breakpoint),
            2 => Ok(Self::PageFault),
            3 => Ok(Self::UndefinedInstruction),
            4 => Ok(Self::GeneralProtection),
            5 => Ok(Self::DoubleFault),
            255 => Ok(Self::Unknown),
            _ => Err(format!(
                "qemu zombie test returned unknown trap kind code {code}"
            )),
        }
    }
}

pub(super) struct ExpectedTrap {
    pub(super) status: u8,
    pub(super) kind: TrapKind,
    pub(super) trapped: bool,
}

pub(super) struct ZombieTrapReply {
    pub(super) status: u8,
    pub(super) kind: TrapKind,
    pub(super) ip: u64,
    pub(super) fault_addr: u64,
    pub(super) trapped: bool,
}

pub(super) fn parse_call_reply(reply: &[u8]) -> ZombieCallReply {
    let result = u64::from_le_bytes(reply[5..13].try_into().expect("reply result length"));
    ZombieCallReply {
        status: reply[4],
        result,
    }
}

pub(super) fn parse_trap_reply(reply: &[u8]) -> Result<ZombieTrapReply, String> {
    Ok(ZombieTrapReply {
        status: reply[4],
        kind: TrapKind::from_code(reply[5])?,
        ip: u64::from_le_bytes(reply[6..14].try_into().expect("reply ip length")),
        fault_addr: u64::from_le_bytes(reply[14..22].try_into().expect("reply fault addr length")),
        trapped: reply[22] & TRAP_FLAG_TRAPPED != 0,
    })
}
