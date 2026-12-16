const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LE: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;

pub(crate) struct KernelImage<'a> {
    entry: u64,
    segments: ProgramHeaders<'a>,
}

impl<'a> KernelImage<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, &'static str> {
        if data.len() < ELF_HEADER_SIZE {
            return Err("kernel ELF too small");
        }
        if &data[0..4] != ELF_MAGIC {
            return Err("kernel ELF has invalid magic");
        }
        if data[4] != ELF_CLASS_64 {
            return Err("kernel ELF is not ELF64");
        }
        if data[5] != ELF_DATA_LE {
            return Err("kernel ELF is not little-endian");
        }

        let elf_type = read_u16(data, 16)?;
        if elf_type != ET_EXEC {
            return Err("kernel ELF is not ET_EXEC");
        }

        let machine = read_u16(data, 18)?;
        if !matches!(machine, EM_X86_64 | EM_AARCH64) {
            return Err("kernel ELF machine is unsupported");
        }

        let entry = read_u64(data, 24)?;
        let phoff = to_usize(read_u64(data, 32))?;
        let phentsize = usize::from(read_u16(data, 54)?);
        let phnum = usize::from(read_u16(data, 56)?);

        if phentsize != PROGRAM_HEADER_SIZE {
            return Err("kernel ELF has unexpected program header size");
        }

        let ph_size = phentsize
            .checked_mul(phnum)
            .ok_or("kernel ELF program header table overflow")?;
        checked_range(data.len(), phoff, ph_size)?;

        let segments = ProgramHeaders {
            data,
            offset: phoff,
            remaining: phnum,
        };
        validate_entry(entry, segments)?;

        Ok(Self { entry, segments })
    }

    pub(crate) fn entry(&self) -> u64 {
        self.entry
    }

    pub(crate) fn segments(&self) -> ProgramHeaders<'a> {
        self.segments
    }
}

/// Where in the file the data of the last segment to load ends, or `None` if
/// the program headers are not all in `head`, the start of the file.
pub(crate) fn segments_end(head: &[u8]) -> Option<usize> {
    let start = to_usize(read_u64(head, 32)).ok()?;
    let count = usize::from(read_u16(head, 56).ok()?);
    let len = count.checked_mul(PROGRAM_HEADER_SIZE)?;
    let headers = head.get(start..start.checked_add(len)?)?;
    let mut last = 0;
    for header in headers.as_chunks::<PROGRAM_HEADER_SIZE>().0 {
        if read_u32(header, 0).ok()? == PT_LOAD {
            let offset = to_usize(read_u64(header, 8)).ok()?;
            let len = to_usize(read_u64(header, 32)).ok()?;
            last = last.max(offset.checked_add(len)?);
        }
    }
    Some(last)
}

#[derive(Clone, Copy)]
pub(crate) struct ProgramHeaders<'a> {
    data: &'a [u8],
    offset: usize,
    remaining: usize,
}

impl<'a> Iterator for ProgramHeaders<'a> {
    type Item = Result<LoadSegment<'a>, &'static str>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining > 0 {
            let offset = self.offset;
            self.offset = self.offset.checked_add(PROGRAM_HEADER_SIZE)?;
            self.remaining -= 1;

            let header = &self.data[offset..offset + PROGRAM_HEADER_SIZE];
            let segment_type = match read_u32(header, 0) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            if segment_type != PT_LOAD {
                continue;
            }

            let flags = match read_u32(header, 4) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            let file_offset = match read_u64(header, 8).and_then(to_usize_u64) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            let virtual_address = match read_u64(header, 16) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            let file_size = match read_u64(header, 32).and_then(to_usize_u64) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            let memory_size = match read_u64(header, 40).and_then(to_usize_u64) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };

            if memory_size < file_size {
                return Some(Err("kernel ELF segment memsz is smaller than filesz"));
            }
            if let Err(err) = checked_range(self.data.len(), file_offset, file_size) {
                return Some(Err(err));
            }

            let file_data = &self.data[file_offset..file_offset + file_size];

            return Some(Ok(LoadSegment {
                virtual_address,
                file_data,
                memory_size,
                writable: flags & PF_W != 0,
                executable: flags & PF_X != 0,
            }));
        }

        None
    }
}

pub(crate) struct LoadSegment<'a> {
    virtual_address: u64,
    file_data: &'a [u8],
    memory_size: usize,
    writable: bool,
    executable: bool,
}

impl<'a> LoadSegment<'a> {
    pub(crate) fn virtual_address(&self) -> u64 {
        self.virtual_address
    }

    pub(crate) fn file_data(&self) -> &'a [u8] {
        self.file_data
    }

    pub(crate) fn memory_size(&self) -> usize {
        self.memory_size
    }

    pub(crate) fn contains_address(&self, address: u64) -> bool {
        let Ok(memory_size) = u64::try_from(self.memory_size) else {
            return false;
        };
        let Some(end) = self.virtual_address.checked_add(memory_size) else {
            return false;
        };

        self.virtual_address <= address && address < end
    }

    pub(crate) fn is_writable(&self) -> bool {
        self.writable
    }

    pub(crate) fn is_executable(&self) -> bool {
        self.executable
    }
}

fn validate_entry(entry: u64, segments: ProgramHeaders<'_>) -> Result<(), &'static str> {
    for segment in segments {
        let segment = segment?;
        if segment.contains_address(entry) && segment.is_executable() {
            return Ok(());
        }
    }

    Err("kernel ELF entry is not inside an executable PT_LOAD segment")
}

fn checked_range(len: usize, offset: usize, size: usize) -> Result<(), &'static str> {
    let end = offset
        .checked_add(size)
        .ok_or("kernel ELF range overflow")?;
    if end > len {
        return Err("kernel ELF range exceeds file size");
    }
    Ok(())
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, &'static str> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or("kernel ELF header is truncated")?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, &'static str> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or("kernel ELF header is truncated")?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, &'static str> {
    let bytes = data
        .get(offset..offset + 8)
        .ok_or("kernel ELF header is truncated")?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn to_usize(value: Result<u64, &'static str>) -> Result<usize, &'static str> {
    value.and_then(to_usize_u64)
}

fn to_usize_u64(value: u64) -> Result<usize, &'static str> {
    usize::try_from(value).map_err(|_| "kernel ELF value does not fit usize")
}
