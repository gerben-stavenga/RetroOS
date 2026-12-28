//! Byte decoder for the 16- and 32-bit x86 instructions handled in software.
//! Trap clients can skip displacement fetches when they already have the
//! fault address. The interpreter also decodes effective addresses.

#![cfg_attr(not(test), no_std)]

/// Operand width for x86 instructions and port I/O.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IoSize {
    Byte  = 0,
    Word  = 1,
    Dword = 2,
}

impl IoSize {
    pub const fn bytes(self) -> u32 {
        match self { IoSize::Byte => 1, IoSize::Word => 2, IoSize::Dword => 4 }
    }
    pub const fn from_u32(v: u32) -> Self {
        match v & 3 { 0 => IoSize::Byte, 1 => IoSize::Word, _ => IoSize::Dword }
    }
}

pub const MAX_LEN: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Segment {
    Es,
    Cs,
    Ss,
    Ds,
    Fs,
    Gs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repeat {
    Equal,
    NotEqual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortOperand {
    Immediate(u8),
    Dx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreSource {
    Register(u8),
    Immediate(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloatFormat {
    F32,
    F64,
    I16,
    I32,
    I64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alu {
    Add,
    Or,
    Adc,
    Sbb,
    And,
    Sub,
    Xor,
    Cmp,
}

impl Alu {
    pub const BY_ENCODING: [Self; 8] = [
        Self::Add,
        Self::Or,
        Self::Adc,
        Self::Sbb,
        Self::And,
        Self::Sub,
        Self::Xor,
        Self::Cmp,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shift {
    Left,
    Right,
    RotateLeft,
    RotateRight,
    DoubleLeft(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Nop,
    Cli,
    Sti,
    PushFlags,
    PopFlags,
    Iret,
    Int(u8),
    Int3,
    Into,
    Icebp,
    Hlt,
    MovCr0 {
        register: u8,
        write: bool,
    },
    Port {
        port: PortOperand,
        size: IoSize,
        output: bool,
    },
    StringPort {
        size: IoSize,
        output: bool,
    },
    Load {
        register: u8,
        size: IoSize,
    },
    Store {
        source: StoreSource,
        size: IoSize,
    },
    LoadAddress {
        register: u8,
        size: IoSize,
    },
    IncDecRegister {
        register: u8,
        size: IoSize,
        decrement: bool,
    },
    IncDecMemory {
        size: IoSize,
        decrement: bool,
    },
    AluGpr {
        alu: Alu,
        destination: u8,
        source: StoreSource,
        size: IoSize,
    },
    ShiftOperand {
        shift: Shift,
        destination: Option<u8>,
        count: u8,
        size: IoSize,
    },
    LoadZeroExtend {
        destination: u8,
        size: IoSize,
        source_size: IoSize,
        source: Option<u8>,
    },
    TestImmediate {
        source: Option<u8>,
        value: u32,
        size: IoSize,
    },
    ShortBranch {
        condition: u8,
        displacement: i8,
    },
    NearBranch {
        condition: u8,
        displacement: i32,
    },
    JumpShort {
        displacement: i8,
    },
    JumpNear {
        displacement: i32,
    },
    CallNear {
        displacement: i32,
    },
    RetNear {
        pop_bytes: u16,
    },
    PushReg {
        register: u8,
        size: IoSize,
    },
    PopReg {
        register: u8,
        size: IoSize,
    },
    Loop {
        /// `0` = LOOPNE (E0), `1` = LOOPE (E1), `2` = LOOP (E2), `3` = JCXZ/JECXZ (E3).
        kind: u8,
        displacement: i8,
    },
    RegisterMove {
        destination: u8,
        source: StoreSource,
        size: IoSize,
    },
    Exchange {
        register: u8,
        size: IoSize,
    },
    StoreString(IoSize),
    LoadString(IoSize),
    MoveString(IoSize),
    ScanString(IoSize),
    CompareString(IoSize),
    AluRegister {
        alu: Alu,
        register: u8,
        register_destination: bool,
        size: IoSize,
    },
    AluImmediate {
        alu: Alu,
        value: u32,
        size: IoSize,
    },
    Test {
        register: u8,
        source: Option<u8>,
        size: IoSize,
    },
    IncDecByte {
        decrement: bool,
    },
    FloatStore {
        format: FloatFormat,
        pop: bool,
    },
    LoadSegment {
        segment: Segment,
        source: Option<u8>,
    },
    PopSegment {
        segment: Segment,
        size: IoSize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub operation: Operation,
    pub length: u32,
    pub operand32: bool,
    pub address32: bool,
    pub segment: Option<Segment>,
    pub repeat: Option<Repeat>,
}

/// Legacy effective address before adding the segment base.
#[derive(Clone, Copy)]
pub struct Address {
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub displacement: u32,
    pub segment: Segment,
}

impl Address {
    fn moffs(displacement: u32) -> Self {
        Self {
            base: None,
            index: None,
            scale: 0,
            displacement,
            segment: Segment::Ds,
        }
    }
}

trait ByteSource {
    fn get_byte(&mut self, offset: usize) -> Option<u8>;
}

impl<F: FnMut(usize) -> Option<u8>> ByteSource for F {
    #[inline(always)]
    fn get_byte(&mut self, offset: usize) -> Option<u8> {
        (self)(offset)
    }
}

impl ByteSource for &[u8] {
    #[inline(always)]
    fn get_byte(&mut self, offset: usize) -> Option<u8> {
        self.get(offset).copied()
    }
}

struct Bytes<F> {
    read: F,
    end: usize,
    position: usize,
    address: Option<Address>,
}

impl<F: ByteSource> Bytes<F> {
    #[inline(always)]
    fn byte(&mut self) -> Option<u8> {
        if self.position == self.end {
            return None;
        }
        let byte = self.read.get_byte(self.position)?;
        self.position += 1;
        Some(byte)
    }

    #[inline(always)]
    fn skip(&mut self, count: usize) -> Option<()> {
        self.position += count;
        (self.position <= self.end).then_some(())
    }

    #[inline(always)]
    fn immediate(&mut self, size: IoSize) -> Option<u32> {
        let mut value = 0;
        for byte in 0..size.bytes() {
            value |= u32::from(self.byte()?) << (byte * 8);
        }
        Some(value)
    }

    #[inline(always)]
    fn displacement<const ADDRESS: bool>(&mut self, size: Option<IoSize>) -> Option<u32> {
        let Some(size) = size else { return Some(0) };
        if ADDRESS {
            self.immediate(size)
        } else {
            self.skip(size.bytes() as usize)?;
            Some(0)
        }
    }

    #[inline(always)]
    fn memory<const ADDRESS: bool>(&mut self, modrm: u8, address32: bool) -> Option<u8> {
        let mode = modrm >> 6;
        if mode == 3 {
            return None;
        }
        let rm = modrm & 7;
        let sib = if address32 && rm == 4 {
            Some(self.byte()?)
        } else {
            None
        };
        let base = sib.map_or(rm, |sib| sib & 7);
        let direct = mode == 0 && base == if address32 { 5 } else { 6 };
        let disp_size = match mode {
            0 if direct => Some(if address32 {
                IoSize::Dword
            } else {
                IoSize::Word
            }),
            1 => Some(IoSize::Byte),
            2 => Some(if address32 {
                IoSize::Dword
            } else {
                IoSize::Word
            }),
            _ => None,
        };
        let displacement = self.displacement::<ADDRESS>(disp_size)?;
        if ADDRESS {
            let (base, index, scale) = if address32 {
                let index = sib.map(|sib| (sib >> 3) & 7).filter(|&index| index != 4);
                (
                    (!direct).then_some(base),
                    index,
                    sib.map_or(0, |sib| sib >> 6),
                )
            } else if direct {
                (None, None, 0)
            } else {
                let (base, index) = [
                    (3, Some(6)),
                    (3, Some(7)),
                    (5, Some(6)),
                    (5, Some(7)),
                    (6, None),
                    (7, None),
                    (5, None),
                    (3, None),
                ][usize::from(rm)];
                (Some(base), index, 0)
            };
            let segment = if matches!(base, Some(4 | 5)) {
                Segment::Ss
            } else {
                Segment::Ds
            };
            let displacement = if mode == 1 {
                displacement as i8 as i32 as u32
            } else {
                displacement
            };
            self.address = Some(Address {
                base,
                index,
                scale,
                segment,
                displacement,
            });
        }
        Some((modrm >> 3) & 7)
    }

    #[inline(always)]
    fn memory_operand<const ADDRESS: bool>(&mut self, address32: bool) -> Option<u8> {
        let modrm = self.byte()?;
        self.memory::<ADDRESS>(modrm, address32)
    }
}

/// Decode one instruction in a legacy code segment. `available` bounds the
/// contiguous byte range. The reader can decline a byte fetch within that
/// range. Displacements are skipped because scalar trap handlers already
/// have the effective linear address.
#[inline]
pub fn decode(
    read: impl FnMut(usize) -> Option<u8>,
    available: usize,
    default32: bool,
) -> Option<Instruction> {
    Some(decode_inner::<false, _>(read, available, default32)?.0)
}

#[inline(always)]
pub fn decode_addressed(
    read: impl FnMut(usize) -> Option<u8>,
    available: usize,
    default32: bool,
) -> Option<(Instruction, Option<Address>)> {
    decode_inner::<true, _>(read, available, default32)
}

#[inline(always)]
pub fn decode_addressed_slice(
    bytes: &[u8],
    default32: bool,
) -> Option<(Instruction, Option<Address>)> {
    decode_inner::<true, _>(bytes, bytes.len(), default32)
}

#[inline(always)]
fn decode_inner<const ADDRESS: bool, F: ByteSource>(
    read: F,
    available: usize,
    default32: bool,
) -> Option<(Instruction, Option<Address>)> {
    use Operation::*;

    let mut bytes = Bytes {
        read,
        end: available.min(MAX_LEN),
        position: 0,
        address: None,
    };
    let mut operand32 = default32;
    let mut address32 = default32;
    let mut segment = None;
    let mut repeat = None;
    let opcode = loop {
        match bytes.byte()? {
            0x26 => segment = Some(Segment::Es),
            0x2e => segment = Some(Segment::Cs),
            0x36 => segment = Some(Segment::Ss),
            0x3e => segment = Some(Segment::Ds),
            0x64 => segment = Some(Segment::Fs),
            0x65 => segment = Some(Segment::Gs),
            0x66 => operand32 = !default32,
            0x67 => address32 = !default32,
            0xf2 => repeat = Some(Repeat::NotEqual),
            0xf3 => repeat = Some(Repeat::Equal),
            opcode => break opcode,
        }
    };
    let wide = if operand32 {
        IoSize::Dword
    } else {
        IoSize::Word
    };
    let size = if opcode & 1 == 0 { IoSize::Byte } else { wide };
    let operation = match opcode {
        0x88..=0x8b => {
            let modrm = bytes.byte()?;
            let register = (modrm >> 3) & 7;
            let to_register = opcode & 2 != 0;
            if ADDRESS && modrm >> 6 == 3 {
                let rm = modrm & 7;
                let (destination, source) = if to_register {
                    (register, rm)
                } else {
                    (rm, register)
                };
                RegisterMove {
                    destination,
                    source: StoreSource::Register(source),
                    size,
                }
            } else {
                bytes.memory::<ADDRESS>(modrm, address32)?;
                if to_register {
                    Load { register, size }
                } else {
                    Store {
                        source: StoreSource::Register(register),
                        size,
                    }
                }
            }
        }
        0x8d if ADDRESS => LoadAddress {
            register: bytes.memory_operand::<ADDRESS>(address32)?,
            size: wide,
        },
        0x8e if ADDRESS => {
            let modrm = bytes.byte()?;
            let segment = match (modrm >> 3) & 7 {
                0 => Segment::Es,
                2 => Segment::Ss,
                3 => Segment::Ds,
                4 => Segment::Fs,
                5 => Segment::Gs,
                _ => return None,
            };
            let source = if modrm >> 6 == 3 {
                Some(modrm & 7)
            } else {
                bytes.memory::<ADDRESS>(modrm, address32)?;
                None
            };
            LoadSegment { segment, source }
        }
        0x07 if ADDRESS => PopSegment {
            segment: Segment::Es,
            size: wide,
        },
        0x17 if ADDRESS => PopSegment {
            segment: Segment::Ss,
            size: wide,
        },
        0x1f if ADDRESS => PopSegment {
            segment: Segment::Ds,
            size: wide,
        },
        0x40..=0x4f if ADDRESS => IncDecRegister {
            register: opcode & 7,
            size: wide,
            decrement: opcode & 8 != 0,
        },
        0x70..=0x7f if ADDRESS => ShortBranch {
            condition: opcode & 15,
            displacement: bytes.byte()? as i8,
        },
        0xe0..=0xe3 if ADDRESS => Loop {
            kind: opcode & 3,
            displacement: bytes.byte()? as i8,
        },
        0x50..=0x57 if ADDRESS => PushReg {
            register: opcode & 7,
            size: wide,
        },
        0x58..=0x5f if ADDRESS => PopReg {
            register: opcode & 7,
            size: wide,
        },
        0xc2 if ADDRESS => RetNear {
            pop_bytes: bytes.immediate(IoSize::Word)? as u16,
        },
        0xc3 if ADDRESS => RetNear { pop_bytes: 0 },
        0xe8 if ADDRESS => {
            let raw = bytes.displacement::<ADDRESS>(Some(wide))?;
            CallNear {
                displacement: if operand32 { raw as i32 } else { i32::from(raw as i16) },
            }
        }
        0xe9 if ADDRESS => {
            let raw = bytes.displacement::<ADDRESS>(Some(wide))?;
            JumpNear {
                displacement: if operand32 { raw as i32 } else { i32::from(raw as i16) },
            }
        }
        0xeb if ADDRESS => JumpShort {
            displacement: bytes.byte()? as i8,
        },
        0xa0..=0xa3 => {
            let displacement = bytes.displacement::<ADDRESS>(Some(if address32 {
                IoSize::Dword
            } else {
                IoSize::Word
            }))?;
            if ADDRESS {
                bytes.address = Some(Address::moffs(displacement));
            }
            if opcode & 2 == 0 {
                Load { register: 0, size }
            } else {
                Store {
                    source: StoreSource::Register(0),
                    size,
                }
            }
        }
        0xc6 | 0xc7 => {
            let modrm = bytes.byte()?;
            if (modrm >> 3) & 7 != 0 {
                return None;
            }
            if ADDRESS && modrm >> 6 == 3 {
                RegisterMove {
                    destination: modrm & 7,
                    source: StoreSource::Immediate(bytes.immediate(size)?),
                    size,
                }
            } else {
                bytes.memory::<ADDRESS>(modrm, address32)?;
                Store {
                    source: StoreSource::Immediate(bytes.immediate(size)?),
                    size,
                }
            }
        }
        0xb0..=0xbf if ADDRESS => {
            let size = if opcode & 8 == 0 { IoSize::Byte } else { wide };
            RegisterMove {
                destination: opcode & 7,
                source: StoreSource::Immediate(bytes.immediate(size)?),
                size,
            }
        }
        0x90 if ADDRESS => Nop,
        0xa4 | 0xa5 => MoveString(size),
        0xa6 | 0xa7 => CompareString(size),
        0xaa | 0xab => StoreString(size),
        0xac | 0xad => LoadString(size),
        0xae | 0xaf => ScanString(size),
        0x86 | 0x87 => Exchange {
            register: bytes.memory_operand::<ADDRESS>(address32)?,
            size,
        },
        0x84 | 0x85 => {
            let modrm = bytes.byte()?;
            let register = (modrm >> 3) & 7;
            if ADDRESS && modrm >> 6 == 3 {
                Test {
                    register,
                    source: Some(modrm & 7),
                    size,
                }
            } else {
                bytes.memory::<ADDRESS>(modrm, address32)?;
                Test {
                    register,
                    source: None,
                    size,
                }
            }
        }
        0x00..=0x3b if opcode & 7 < 4 => {
            let alu = Alu::BY_ENCODING[usize::from(opcode >> 3)];
            let modrm = bytes.byte()?;
            let register = (modrm >> 3) & 7;
            let register_destination = opcode & 2 != 0;
            if ADDRESS && modrm >> 6 == 3 {
                let rm = modrm & 7;
                let (destination, source) = if register_destination {
                    (register, rm)
                } else {
                    (rm, register)
                };
                AluGpr {
                    alu,
                    destination,
                    source: StoreSource::Register(source),
                    size,
                }
            } else {
                bytes.memory::<ADDRESS>(modrm, address32)?;
                AluRegister {
                    alu,
                    register,
                    register_destination,
                    size,
                }
            }
        }
        0x04..=0x3d if ADDRESS && matches!(opcode & 7, 4 | 5) => AluGpr {
            alu: Alu::BY_ENCODING[usize::from(opcode >> 3)],
            destination: 0,
            source: StoreSource::Immediate(bytes.immediate(size)?),
            size,
        },
        0x80 | 0x81 | 0x83 => {
            let modrm = bytes.byte()?;
            let alu = Alu::BY_ENCODING[usize::from((modrm >> 3) & 7)];
            let register = ADDRESS && modrm >> 6 == 3;
            if !register {
                bytes.memory::<ADDRESS>(modrm, address32)?;
            }
            let value = if opcode == 0x83 {
                let signed = bytes.byte()? as i8;
                if operand32 {
                    signed as i32 as u32
                } else {
                    signed as i16 as u16 as u32
                }
            } else {
                bytes.immediate(size)?
            };
            if register {
                AluGpr {
                    alu,
                    destination: modrm & 7,
                    source: StoreSource::Immediate(value),
                    size,
                }
            } else {
                AluImmediate { alu, value, size }
            }
        }
        0xff if ADDRESS => {
            let extension = bytes.memory_operand::<ADDRESS>(address32)?;
            match extension {
                0 | 1 => IncDecMemory {
                    size,
                    decrement: extension == 1,
                },
                _ => return None,
            }
        }
        0xc0 | 0xc1 | 0xd0 | 0xd1 if ADDRESS => {
            let modrm = bytes.byte()?;
            let shift = match (modrm >> 3) & 7 {
                0 => Shift::RotateLeft,
                1 => Shift::RotateRight,
                4 => Shift::Left,
                5 => Shift::Right,
                _ => return None,
            };
            let destination = if modrm >> 6 == 3 {
                Some(modrm & 7)
            } else {
                bytes.memory::<ADDRESS>(modrm, address32)?;
                None
            };
            let count = if opcode >= 0xd0 { 1 } else { bytes.byte()? };
            ShiftOperand {
                shift,
                destination,
                count,
                size,
            }
        }
        0xa8 | 0xa9 if ADDRESS => TestImmediate {
            source: Some(0),
            value: bytes.immediate(size)?,
            size,
        },
        0xf6 | 0xf7 if ADDRESS => {
            let modrm = bytes.byte()?;
            if modrm & 0x38 != 0 {
                return None;
            }
            let source = if modrm >> 6 == 3 {
                Some(modrm & 7)
            } else {
                bytes.memory::<ADDRESS>(modrm, address32)?;
                None
            };
            TestImmediate {
                source,
                value: bytes.immediate(size)?,
                size,
            }
        }
        0xfe => {
            let modrm = bytes.byte()?;
            let decrement = match (modrm >> 3) & 7 {
                0 => false,
                1 => true,
                _ => return None,
            };
            if modrm >> 6 == 3 {
                if !ADDRESS {
                    return None;
                }
                IncDecRegister {
                    register: modrm & 7,
                    size: IoSize::Byte,
                    decrement,
                }
            } else {
                bytes.memory::<ADDRESS>(modrm, address32)?;
                IncDecByte { decrement }
            }
        }
        0xd9 | 0xdb | 0xdd | 0xdf => {
            let extension = bytes.memory_operand::<ADDRESS>(address32)?;
            let format = match (opcode, extension) {
                (0xd9, 2 | 3) => FloatFormat::F32,
                (0xdd, 2 | 3) => FloatFormat::F64,
                (0xdb, 2 | 3) => FloatFormat::I32,
                (0xdf, 2 | 3) => FloatFormat::I16,
                (0xdf, 7) => FloatFormat::I64,
                _ => return None,
            };
            FloatStore {
                format,
                pop: matches!(extension, 3 | 7),
            }
        }
        0x0f => match bytes.byte()? {
            opcode @ 0x80..=0x8f if ADDRESS => {
                let raw = bytes.displacement::<ADDRESS>(Some(wide))?;
                NearBranch {
                    condition: opcode & 15,
                    displacement: if operand32 { raw as i32 } else { i32::from(raw as i16) },
                }
            }
            opcode @ (0x20 | 0x22) => {
                let modrm = bytes.byte()?;
                if modrm & 0xf8 != 0xc0 {
                    return None;
                }
                MovCr0 {
                    register: modrm & 7,
                    write: opcode == 0x22,
                }
            }
            0xa1 if ADDRESS => PopSegment {
                segment: Segment::Fs,
                size: wide,
            },
            0xa9 if ADDRESS => PopSegment {
                segment: Segment::Gs,
                size: wide,
            },
            0xa4 if ADDRESS => {
                let modrm = bytes.byte()?;
                if modrm >> 6 != 3 {
                    return None;
                }
                ShiftOperand {
                    shift: Shift::DoubleLeft((modrm >> 3) & 7),
                    destination: Some(modrm & 7),
                    count: bytes.byte()?,
                    size: wide,
                }
            }
            opcode @ (0xb6 | 0xb7) if ADDRESS && (opcode == 0xb6 || operand32) => {
                let modrm = bytes.byte()?;
                let source = if modrm >> 6 == 3 {
                    Some(modrm & 7)
                } else {
                    bytes.memory::<ADDRESS>(modrm, address32)?;
                    None
                };
                LoadZeroExtend {
                    destination: (modrm >> 3) & 7,
                    size: wide,
                    source,
                    source_size: if opcode == 0xb6 {
                        IoSize::Byte
                    } else {
                        IoSize::Word
                    },
                }
            }
            _ => return None,
        },
        0xfa => Cli,
        0xfb => Sti,
        0x9c => PushFlags,
        0x9d => PopFlags,
        0xcf => Iret,
        0xcd => Int(bytes.byte()?),
        0xcc => Int3,
        0xce => Into,
        0xf1 => Icebp,
        0xf4 => Hlt,
        0xe4..=0xe7 => Port {
            port: PortOperand::Immediate(bytes.byte()?),
            size,
            output: opcode & 2 != 0,
        },
        0xec..=0xef => Port {
            port: PortOperand::Dx,
            size,
            output: opcode & 2 != 0,
        },
        0x6c..=0x6f => StringPort {
            size,
            output: opcode & 2 != 0,
        },
        _ => return None,
    };
    Some((
        Instruction {
            operation,
            length: bytes.position as u32,
            operand32,
            address32,
            segment,
            repeat,
        },
        bytes.address,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_slice(bytes: &[u8], default32: bool) -> Option<Instruction> {
        decode(|at| bytes.get(at).copied(), bytes.len(), default32)
    }

    #[test]
    fn decodes_legacy_prefixes_and_string_io() {
        let bytes = [0x66, 0x66, 0x67, 0x67, 0x26, 0x64, 0xf2, 0xf3, 0x6f];
        let decoded = decode_slice(&bytes, false).unwrap();
        assert_eq!(decoded.length, bytes.len() as u32);
        assert!(decoded.operand32 && decoded.address32);
        assert_eq!(decoded.segment, Some(Segment::Fs));
        assert_eq!(decoded.repeat, Some(Repeat::Equal));
        assert_eq!(
            decoded.operation,
            Operation::StringPort {
                size: IoSize::Dword,
                output: true
            }
        );
        assert_eq!(
            decode_slice(&[0x66, 0xcf], true).unwrap().operation,
            Operation::Iret
        );
        assert!(!decode_slice(&[0x66, 0xcf], true).unwrap().operand32);
    }

    #[test]
    fn enforces_instruction_length_and_operand_bounds() {
        let mut bytes = [0x66; MAX_LEN + 1];
        bytes[MAX_LEN - 2] = 0xe7;
        assert_eq!(decode_slice(&bytes, false).unwrap().length, MAX_LEN as u32);
        bytes[MAX_LEN - 2] = 0x66;
        bytes[MAX_LEN - 1] = 0xe7;
        assert!(decode_slice(&bytes, false).is_none());
        assert!(decode_slice(&[0x89, 0x04], true).is_none()); // missing SIB
        assert!(decode_slice(&[0x89, 0x06, 0x00], false).is_none()); // incomplete disp16
        assert!(decode_slice(&[0x89, 0xc0], true).is_none()); // register destination
    }

    #[test]
    fn locates_immediate_after_sib_and_displacement() {
        let bytes = [0x83, 0x24, 0x8d, 0, 0, 0, 0, 0xfe];
        let decoded = decode_slice(&bytes, true).unwrap();
        assert_eq!(decoded.length, bytes.len() as u32);
        assert_eq!(
            decoded.operation,
            Operation::AluImmediate {
                alu: Alu::And,
                value: 0xffff_fffe,
                size: IoSize::Dword,
            }
        );
    }

    #[test]
    fn restricts_control_register_decode_to_cr0() {
        assert_eq!(
            decode_slice(&[0x0f, 0x22, 0xc3], false).unwrap().operation,
            Operation::MovCr0 {
                register: 3,
                write: true
            }
        );
        assert!(decode_slice(&[0x0f, 0x20, 0xd8], false).is_none()); // CR3
        assert!(decode_slice(&[0x0f, 0x20, 0x00], false).is_none()); // memory
    }
}
