use iced_x86::Register;

pub const FLAG_CF: u64 = 1 << 0;
pub const FLAG_ZF: u64 = 1 << 6;
pub const FLAG_SF: u64 = 1 << 7;
pub const FLAG_DF: u64 = 1 << 10;
pub const FLAG_OF: u64 = 1 << 11;

pub struct CpuState {
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub gs_base: u64,
}

// Mapping from iced-x86 Register enum to our GPR index
fn reg64_index(r: Register) -> usize {
    match r {
        Register::RAX => 0,
        Register::RCX => 1,
        Register::RDX => 2,
        Register::RBX => 3,
        Register::RSP => 4,
        Register::RBP => 5,
        Register::RSI => 6,
        Register::RDI => 7,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ => panic!("not a 64-bit GPR: {:?}", r),
    }
}

fn reg32_to_64(r: Register) -> Register {
    match r {
        Register::EAX => Register::RAX,
        Register::ECX => Register::RCX,
        Register::EDX => Register::RDX,
        Register::EBX => Register::RBX,
        Register::ESP => Register::RSP,
        Register::EBP => Register::RBP,
        Register::ESI => Register::RSI,
        Register::EDI => Register::RDI,
        Register::R8D => Register::R8,
        Register::R9D => Register::R9,
        Register::R10D => Register::R10,
        Register::R11D => Register::R11,
        Register::R12D => Register::R12,
        Register::R13D => Register::R13,
        Register::R14D => Register::R14,
        Register::R15D => Register::R15,
        _ => r,
    }
}

fn reg16_to_64(r: Register) -> Register {
    match r {
        Register::AX => Register::RAX,
        Register::CX => Register::RCX,
        Register::DX => Register::RDX,
        Register::BX => Register::RBX,
        Register::SP => Register::RSP,
        Register::BP => Register::RBP,
        Register::SI => Register::RSI,
        Register::DI => Register::RDI,
        Register::R8W => Register::R8,
        Register::R9W => Register::R9,
        Register::R10W => Register::R10,
        Register::R11W => Register::R11,
        Register::R12W => Register::R12,
        Register::R13W => Register::R13,
        Register::R14W => Register::R14,
        Register::R15W => Register::R15,
        _ => r,
    }
}

fn reg8_to_64(r: Register) -> (Register, bool) {
    // Returns (64-bit parent, is_high_byte)
    match r {
        Register::AL => (Register::RAX, false),
        Register::CL => (Register::RCX, false),
        Register::DL => (Register::RDX, false),
        Register::BL => (Register::RBX, false),
        Register::AH => (Register::RAX, true),
        Register::CH => (Register::RCX, true),
        Register::DH => (Register::RDX, true),
        Register::BH => (Register::RBX, true),
        Register::SPL => (Register::RSP, false),
        Register::BPL => (Register::RBP, false),
        Register::SIL => (Register::RSI, false),
        Register::DIL => (Register::RDI, false),
        Register::R8L => (Register::R8, false),
        Register::R9L => (Register::R9, false),
        Register::R10L => (Register::R10, false),
        Register::R11L => (Register::R11, false),
        Register::R12L => (Register::R12, false),
        Register::R13L => (Register::R13, false),
        Register::R14L => (Register::R14, false),
        Register::R15L => (Register::R15, false),
        _ => panic!("not an 8-bit GPR: {:?}", r),
    }
}

impl CpuState {
    pub fn new() -> Self {
        Self {
            gpr: [0u64; 16],
            rip: 0,
            rflags: 0x202, // IF set
            gs_base: 0,
        }
    }

    pub fn get_reg64(&self, r: Register) -> u64 {
        self.gpr[reg64_index(r)]
    }

    pub fn set_reg64(&mut self, r: Register, val: u64) {
        self.gpr[reg64_index(r)] = val;
    }

    pub fn get_reg32(&self, r: Register) -> u32 {
        let r64 = reg32_to_64(r);
        self.gpr[reg64_index(r64)] as u32
    }

    pub fn set_reg32(&mut self, r: Register, val: u32) {
        // Writing to 32-bit register zero-extends to 64 bits
        let r64 = reg32_to_64(r);
        self.gpr[reg64_index(r64)] = val as u64;
    }

    pub fn get_reg16(&self, r: Register) -> u16 {
        let r64 = reg16_to_64(r);
        self.gpr[reg64_index(r64)] as u16
    }

    pub fn set_reg16(&mut self, r: Register, val: u16) {
        let r64 = reg16_to_64(r);
        let idx = reg64_index(r64);
        self.gpr[idx] = (self.gpr[idx] & !0xFFFF) | val as u64;
    }

    pub fn get_reg8(&self, r: Register) -> u8 {
        let (r64, high) = reg8_to_64(r);
        let val = self.gpr[reg64_index(r64)];
        if high { (val >> 8) as u8 } else { val as u8 }
    }

    pub fn set_reg8(&mut self, r: Register, val: u8) {
        let (r64, high) = reg8_to_64(r);
        let idx = reg64_index(r64);
        if high {
            self.gpr[idx] = (self.gpr[idx] & !0xFF00) | ((val as u64) << 8);
        } else {
            self.gpr[idx] = (self.gpr[idx] & !0xFF) | val as u64;
        }
    }

    /// Read register value at its natural width
    pub fn get_reg(&self, r: Register) -> u64 {
        match register_size(r) {
            8 => self.get_reg64(r),
            4 => self.get_reg32(r) as u64,
            2 => self.get_reg16(r) as u64,
            1 => self.get_reg8(r) as u64,
            _ => panic!("unsupported register: {:?}", r),
        }
    }

    /// Write register value at its natural width
    pub fn set_reg(&mut self, r: Register, val: u64) {
        match register_size(r) {
            8 => self.set_reg64(r, val),
            4 => self.set_reg32(r, val as u32),
            2 => self.set_reg16(r, val as u16),
            1 => self.set_reg8(r, val as u8),
            _ => panic!("unsupported register: {:?}", r),
        }
    }

    pub fn get_flag(&self, flag: u64) -> bool {
        (self.rflags & flag) != 0
    }

    pub fn set_flag(&mut self, flag: u64, val: bool) {
        if val {
            self.rflags |= flag;
        } else {
            self.rflags &= !flag;
        }
    }

    /// Update ZF, SF for a result of given bit width
    pub fn update_zf_sf(&mut self, result: u64, bits: u32) {
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let masked = result & mask;
        self.set_flag(FLAG_ZF, masked == 0);
        self.set_flag(FLAG_SF, (masked >> (bits - 1)) & 1 == 1);
    }
}

pub fn register_size(r: Register) -> u32 {
    match r {
        Register::RAX | Register::RCX | Register::RDX | Register::RBX |
        Register::RSP | Register::RBP | Register::RSI | Register::RDI |
        Register::R8 | Register::R9 | Register::R10 | Register::R11 |
        Register::R12 | Register::R13 | Register::R14 | Register::R15 => 8,

        Register::EAX | Register::ECX | Register::EDX | Register::EBX |
        Register::ESP | Register::EBP | Register::ESI | Register::EDI |
        Register::R8D | Register::R9D | Register::R10D | Register::R11D |
        Register::R12D | Register::R13D | Register::R14D | Register::R15D => 4,

        Register::AX | Register::CX | Register::DX | Register::BX |
        Register::SP | Register::BP | Register::SI | Register::DI |
        Register::R8W | Register::R9W | Register::R10W | Register::R11W |
        Register::R12W | Register::R13W | Register::R14W | Register::R15W => 2,

        Register::AL | Register::CL | Register::DL | Register::BL |
        Register::AH | Register::CH | Register::DH | Register::BH |
        Register::SPL | Register::BPL | Register::SIL | Register::DIL |
        Register::R8L | Register::R9L | Register::R10L | Register::R11L |
        Register::R12L | Register::R13L | Register::R14L | Register::R15L => 1,

        _ => 0,
    }
}
