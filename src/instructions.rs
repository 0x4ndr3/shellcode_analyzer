use iced_x86::{Instruction, Mnemonic, OpKind, Register, ConditionCode};
use crate::cpu::{self, CpuState, FLAG_CF, FLAG_ZF, FLAG_SF, FLAG_OF, FLAG_DF};
use crate::memory::VirtualMemory;

/// Execute a single instruction. Returns false if emulation should stop.
pub fn execute(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) -> bool {
    match instr.mnemonic() {
        Mnemonic::Nop | Mnemonic::Endbr64 => {},
        Mnemonic::Int3 => {
            println!("[CPU] INT3 at 0x{:X}", cpu.rip);
            return false;
        }
        Mnemonic::Mov => exec_mov(cpu, mem, instr),
        Mnemonic::Movzx => exec_movzx(cpu, mem, instr),
        Mnemonic::Movsx | Mnemonic::Movsxd => exec_movsx(cpu, mem, instr),
        Mnemonic::Lea => exec_lea(cpu, mem, instr),
        Mnemonic::Push => exec_push(cpu, mem, instr),
        Mnemonic::Pop => exec_pop(cpu, mem, instr),
        Mnemonic::Xchg => exec_xchg(cpu, mem, instr),
        Mnemonic::Add => exec_add(cpu, mem, instr),
        Mnemonic::Sub => exec_sub(cpu, mem, instr),
        Mnemonic::Inc => exec_inc(cpu, mem, instr),
        Mnemonic::Dec => exec_dec(cpu, mem, instr),
        Mnemonic::Neg => exec_neg(cpu, mem, instr),
        Mnemonic::Mul => exec_mul(cpu, mem, instr),
        Mnemonic::Imul => exec_imul(cpu, mem, instr),
        Mnemonic::Div => exec_div(cpu, mem, instr),
        Mnemonic::Idiv => exec_idiv(cpu, mem, instr),
        Mnemonic::And => exec_and(cpu, mem, instr),
        Mnemonic::Or => exec_or(cpu, mem, instr),
        Mnemonic::Xor => exec_xor(cpu, mem, instr),
        Mnemonic::Not => exec_not(cpu, mem, instr),
        Mnemonic::Shl => exec_shl(cpu, mem, instr),
        Mnemonic::Shr => exec_shr(cpu, mem, instr),
        Mnemonic::Sar => exec_sar(cpu, mem, instr),
        Mnemonic::Rol => exec_rol(cpu, mem, instr),
        Mnemonic::Ror => exec_ror(cpu, mem, instr),
        Mnemonic::Test => exec_test(cpu, mem, instr),
        Mnemonic::Cmp => exec_cmp(cpu, mem, instr),
        Mnemonic::Call => return exec_call(cpu, mem, instr),
        Mnemonic::Ret => exec_ret(cpu, mem, instr),
        Mnemonic::Jmp => exec_jmp(cpu, mem, instr),
        Mnemonic::Cdq => {
            // Sign-extend EAX into EDX:EAX
            let eax = cpu.get_reg(Register::EAX) as u32;
            let edx = if eax & 0x8000_0000 != 0 { 0xFFFF_FFFFu32 } else { 0u32 };
            cpu.set_reg(Register::EDX, edx as u64);
        }
        Mnemonic::Cqo => {
            // Sign-extend RAX into RDX:RAX
            let rax = cpu.get_reg64(Register::RAX);
            let rdx = if rax & 0x8000_0000_0000_0000 != 0 { u64::MAX } else { 0u64 };
            cpu.set_reg64(Register::RDX, rdx);
        }
        Mnemonic::Cwde => {
            let ax = cpu.get_reg(Register::AX) as i16;
            cpu.set_reg(Register::EAX, ax as i32 as u32 as u64);
        }
        Mnemonic::Cbw => {
            let al = cpu.get_reg(Register::AL) as i8;
            cpu.set_reg(Register::AX, al as i16 as u16 as u64);
        }
        Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq => {
            exec_stos(cpu, mem, instr);
        }
        Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq => {
            exec_movs(cpu, mem, instr);
        }
        Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => {
            exec_lods(cpu, mem, instr);
        }
        Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq => {
            exec_scas(cpu, mem, instr);
        }
        Mnemonic::Cld => cpu.set_flag(FLAG_DF, false),
        Mnemonic::Std => cpu.set_flag(FLAG_DF, true),
        Mnemonic::Clc => cpu.set_flag(FLAG_CF, false),
        Mnemonic::Stc => cpu.set_flag(FLAG_CF, true),
        Mnemonic::Cmc => {
            let cf = cpu.get_flag(FLAG_CF);
            cpu.set_flag(FLAG_CF, !cf);
        }
        Mnemonic::Setae | Mnemonic::Seta | Mnemonic::Setbe | Mnemonic::Setb |
        Mnemonic::Sete | Mnemonic::Setne | Mnemonic::Setg | Mnemonic::Setge |
        Mnemonic::Setl | Mnemonic::Setle | Mnemonic::Sets | Mnemonic::Setns |
        Mnemonic::Seto | Mnemonic::Setno | Mnemonic::Setp | Mnemonic::Setnp => {
            exec_setcc(cpu, mem, instr);
        }
        Mnemonic::Bswap => exec_bswap(cpu, instr),
        Mnemonic::Bt => exec_bt(cpu, mem, instr),
        Mnemonic::Bsf => exec_bsf(cpu, mem, instr),
        Mnemonic::Bsr => exec_bsr(cpu, mem, instr),
        _ => {
            // Check for Jcc (conditional jumps)
            if is_jcc(instr.mnemonic()) {
                exec_jcc(cpu, mem, instr);
            } else if is_cmovcc(instr.mnemonic()) {
                exec_cmovcc(cpu, mem, instr);
            } else {
                println!("[CPU] Unimplemented: {:?} at 0x{:X}", instr.mnemonic(), cpu.rip);
                return false;
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Operand helpers
// ---------------------------------------------------------------------------

fn operand_size(instr: &Instruction, op_idx: u32) -> u32 {
    match instr.op_kind(op_idx) {
        OpKind::Register => cpu::register_size(instr.op_register(op_idx)),
        OpKind::Memory => instr.memory_size().size() as u32,
        OpKind::Immediate8 => 1,
        OpKind::Immediate16 => 2,
        OpKind::Immediate32 | OpKind::Immediate32to64 => 4,
        OpKind::Immediate64 => 8,
        OpKind::Immediate8to16 => 2,
        OpKind::Immediate8to32 => 4,
        OpKind::Immediate8to64 => 8,
        _ => 8, // default
    }
}

fn calc_mem_addr(cpu: &CpuState, _mem: &mut VirtualMemory, instr: &Instruction) -> u64 {
    // RIP-relative: iced-x86 resolves the absolute address into memory_displacement64()
    if instr.memory_base() == Register::RIP {
        return instr.memory_displacement64();
    }

    let mut addr: u64 = 0;

    if instr.memory_base() != Register::None {
        addr = addr.wrapping_add(cpu.get_reg(instr.memory_base()));
    }

    if instr.memory_index() != Register::None {
        let index_val = cpu.get_reg(instr.memory_index());
        let scale = instr.memory_index_scale() as u64;
        addr = addr.wrapping_add(index_val.wrapping_mul(scale));
    }

    addr = addr.wrapping_add(instr.memory_displacement64());

    // Segment override: GS
    if instr.segment_prefix() == Register::GS {
        addr = addr.wrapping_add(cpu.gs_base);
    }

    addr
}

fn read_operand(cpu: &CpuState, mem: &mut VirtualMemory, instr: &Instruction, op_idx: u32) -> u64 {
    match instr.op_kind(op_idx) {
        OpKind::Register => cpu.get_reg(instr.op_register(op_idx)),
        OpKind::Memory => {
            let addr = calc_mem_addr(cpu, mem, instr);
            let size = instr.memory_size().size();
            match size {
                1 => mem.read_u8(addr) as u64,
                2 => mem.read_u16(addr) as u64,
                4 => mem.read_u32(addr) as u64,
                8 => mem.read_u64(addr),
                _ => {
                    eprintln!("[CPU] Unsupported memory size: {} at 0x{:X}", size, cpu.rip);
                    0
                }
            }
        }
        OpKind::Immediate8 => instr.immediate8() as u64,
        OpKind::Immediate16 => instr.immediate16() as u64,
        OpKind::Immediate32 => instr.immediate32() as u64,
        OpKind::Immediate64 => instr.immediate64(),
        OpKind::Immediate8to16 => instr.immediate8to16() as u16 as u64,
        OpKind::Immediate8to32 => instr.immediate8to32() as u32 as u64,
        OpKind::Immediate8to64 => instr.immediate8to64() as u64,
        OpKind::Immediate32to64 => instr.immediate32to64() as u64,
        _ => {
            eprintln!("[CPU] Unsupported operand kind: {:?} at 0x{:X}", instr.op_kind(op_idx), cpu.rip);
            0
        }
    }
}

fn write_operand(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction, op_idx: u32, val: u64) {
    match instr.op_kind(op_idx) {
        OpKind::Register => cpu.set_reg(instr.op_register(op_idx), val),
        OpKind::Memory => {
            let addr = calc_mem_addr(cpu, mem, instr);
            let size = instr.memory_size().size();
            match size {
                1 => mem.write_u8(addr, val as u8),
                2 => mem.write_u16(addr, val as u16),
                4 => mem.write_u32(addr, val as u32),
                8 => mem.write_u64(addr, val),
                _ => eprintln!("[CPU] Unsupported memory write size: {}", size),
            }
        }
        _ => eprintln!("[CPU] Cannot write to operand kind: {:?}", instr.op_kind(op_idx)),
    }
}

fn dest_size(instr: &Instruction) -> u32 {
    operand_size(instr, 0)
}

// ---------------------------------------------------------------------------
// Data movement
// ---------------------------------------------------------------------------

fn exec_mov(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let val = read_operand(cpu, mem, instr, 1);
    write_operand(cpu, mem, instr, 0, val);
}

fn exec_movzx(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let val = read_operand(cpu, mem, instr, 1);
    // Zero extension is implicit since read_operand returns u64 with upper bits zero
    write_operand(cpu, mem, instr, 0, val);
}

fn exec_movsx(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let val = read_operand(cpu, mem, instr, 1);
    let src_size = operand_size(instr, 1);
    let dst_size = dest_size(instr);

    let sign_extended = match src_size {
        1 => val as u8 as i8 as i64 as u64,
        2 => val as u16 as i16 as i64 as u64,
        4 => val as u32 as i32 as i64 as u64,
        _ => val,
    };

    // Mask to destination size (32-bit write zero-extends to 64 handled by set_reg)
    let result = match dst_size {
        2 => sign_extended & 0xFFFF,
        4 => sign_extended & 0xFFFF_FFFF,
        8 => sign_extended,
        _ => sign_extended,
    };

    write_operand(cpu, mem, instr, 0, result);
}

fn exec_lea(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    // LEA computes the effective address without accessing memory
    let addr = calc_mem_addr(cpu, mem, instr);
    let dst_reg = instr.op_register(0);
    cpu.set_reg(dst_reg, addr);
}

fn exec_push(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let val = read_operand(cpu, mem, instr, 0);
    let rsp = cpu.get_reg64(Register::RSP) - 8;
    cpu.set_reg64(Register::RSP, rsp);
    mem.write_u64(rsp, val);
}

fn exec_pop(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let rsp = cpu.get_reg64(Register::RSP);
    let val = mem.read_u64(rsp);
    cpu.set_reg64(Register::RSP, rsp + 8);
    write_operand(cpu, mem, instr, 0, val);
}

fn exec_xchg(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let b = read_operand(cpu, mem, instr, 1);
    write_operand(cpu, mem, instr, 0, b);
    write_operand(cpu, mem, instr, 1, a);
}

// ---------------------------------------------------------------------------
// Arithmetic
// ---------------------------------------------------------------------------

fn exec_add(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let b = read_operand(cpu, mem, instr, 1);
    let bits = dest_size(instr) * 8;
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let result = a.wrapping_add(b);
    let masked = result & mask;

    write_operand(cpu, mem, instr, 0, masked);
    cpu.update_zf_sf(masked, bits);
    cpu.set_flag(FLAG_CF, result > mask);
    // Overflow: both operands same sign, result different sign
    let sign_bit = 1u64 << (bits - 1);
    let of = ((a ^ !b) & (a ^ masked) & sign_bit) != 0;
    cpu.set_flag(FLAG_OF, of);
}

fn exec_sub(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let b = read_operand(cpu, mem, instr, 1);
    let bits = dest_size(instr) * 8;
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let result = a.wrapping_sub(b) & mask;

    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    cpu.set_flag(FLAG_CF, (a & mask) < (b & mask));
    let sign_bit = 1u64 << (bits - 1);
    let of = ((a ^ b) & (a ^ result) & sign_bit) != 0;
    cpu.set_flag(FLAG_OF, of);
}

fn exec_inc(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let bits = dest_size(instr) * 8;
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let result = a.wrapping_add(1) & mask;
    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    // INC does not affect CF
    let sign_bit = 1u64 << (bits - 1);
    let of = (a & sign_bit) == 0 && (result & sign_bit) != 0 && a & mask == sign_bit - 1;
    cpu.set_flag(FLAG_OF, of);
}

fn exec_dec(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let bits = dest_size(instr) * 8;
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let result = a.wrapping_sub(1) & mask;
    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    let sign_bit = 1u64 << (bits - 1);
    let of = (a & sign_bit) != 0 && (result & sign_bit) == 0 && result & mask == sign_bit - 1;
    cpu.set_flag(FLAG_OF, of);
}

fn exec_neg(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let bits = dest_size(instr) * 8;
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let result = (0u64.wrapping_sub(a)) & mask;
    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    cpu.set_flag(FLAG_CF, a != 0);
    let sign_bit = 1u64 << (bits - 1);
    cpu.set_flag(FLAG_OF, (a & mask) == sign_bit);
}

fn exec_mul(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let src = read_operand(cpu, mem, instr, 0);
    let bits = operand_size(instr, 0) * 8;

    match bits {
        8 => {
            let al = cpu.get_reg(Register::AL);
            let result = al * src;
            cpu.set_reg(Register::AX, result & 0xFFFF);
            cpu.set_flag(FLAG_CF, (result >> 8) != 0);
            cpu.set_flag(FLAG_OF, (result >> 8) != 0);
        }
        16 => {
            let ax = cpu.get_reg(Register::AX);
            let result = ax * src;
            cpu.set_reg(Register::AX, result & 0xFFFF);
            cpu.set_reg(Register::DX, (result >> 16) & 0xFFFF);
            cpu.set_flag(FLAG_CF, (result >> 16) != 0);
            cpu.set_flag(FLAG_OF, (result >> 16) != 0);
        }
        32 => {
            let eax = cpu.get_reg(Register::EAX) as u64;
            let result = eax * (src & 0xFFFF_FFFF);
            cpu.set_reg(Register::EAX, result & 0xFFFF_FFFF);
            cpu.set_reg(Register::EDX, (result >> 32) & 0xFFFF_FFFF);
            cpu.set_flag(FLAG_CF, (result >> 32) != 0);
            cpu.set_flag(FLAG_OF, (result >> 32) != 0);
        }
        64 => {
            let rax = cpu.get_reg64(Register::RAX) as u128;
            let result = rax * src as u128;
            cpu.set_reg64(Register::RAX, result as u64);
            cpu.set_reg64(Register::RDX, (result >> 64) as u64);
            cpu.set_flag(FLAG_CF, (result >> 64) != 0);
            cpu.set_flag(FLAG_OF, (result >> 64) != 0);
        }
        _ => {}
    }
}

fn exec_imul(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let op_count = instr.op_count();

    if op_count == 1 {
        // One-operand form: like MUL but signed
        let src = read_operand(cpu, mem, instr, 0) as i64;
        let bits = operand_size(instr, 0) * 8;
        match bits {
            32 => {
                let eax = cpu.get_reg(Register::EAX) as i32 as i64;
                let result = eax * (src as i32 as i64);
                cpu.set_reg(Register::EAX, result as u32 as u64);
                cpu.set_reg(Register::EDX, (result >> 32) as u32 as u64);
            }
            64 => {
                let rax = cpu.get_reg64(Register::RAX) as i64 as i128;
                let result = rax * src as i128;
                cpu.set_reg64(Register::RAX, result as u64);
                cpu.set_reg64(Register::RDX, (result >> 64) as u64);
            }
            _ => {}
        }
    } else if op_count == 2 {
        // Two-operand: dst = dst * src
        let a = read_operand(cpu, mem, instr, 0) as i64;
        let b = read_operand(cpu, mem, instr, 1) as i64;
        let bits = dest_size(instr) * 8;
        let result = a.wrapping_mul(b);
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        write_operand(cpu, mem, instr, 0, result as u64 & mask);
        cpu.update_zf_sf(result as u64 & mask, bits);
    } else if op_count == 3 {
        // Three-operand: dst = src1 * imm
        let a = read_operand(cpu, mem, instr, 1) as i64;
        let b = read_operand(cpu, mem, instr, 2) as i64;
        let bits = dest_size(instr) * 8;
        let result = a.wrapping_mul(b);
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        write_operand(cpu, mem, instr, 0, result as u64 & mask);
        cpu.update_zf_sf(result as u64 & mask, bits);
    }
}

fn exec_div(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let divisor = read_operand(cpu, mem, instr, 0);
    let bits = operand_size(instr, 0) * 8;

    if divisor == 0 {
        println!("[CPU] Division by zero at 0x{:X}", cpu.rip);
        return;
    }

    match bits {
        32 => {
            let edx = cpu.get_reg(Register::EDX) as u64;
            let eax = cpu.get_reg(Register::EAX) as u64;
            let dividend = (edx << 32) | eax;
            let div_val = divisor & 0xFFFF_FFFF;
            cpu.set_reg(Register::EAX, (dividend / div_val) as u64);
            cpu.set_reg(Register::EDX, (dividend % div_val) as u64);
        }
        64 => {
            let rdx = cpu.get_reg64(Register::RDX) as u128;
            let rax = cpu.get_reg64(Register::RAX) as u128;
            let dividend = (rdx << 64) | rax;
            let quotient = dividend / divisor as u128;
            let remainder = dividend % divisor as u128;
            cpu.set_reg64(Register::RAX, quotient as u64);
            cpu.set_reg64(Register::RDX, remainder as u64);
        }
        8 => {
            let ax = cpu.get_reg(Register::AX);
            cpu.set_reg(Register::AL, (ax / divisor) as u64);
            cpu.set_reg(Register::AH, (ax % divisor) as u64);
        }
        _ => {}
    }
}

fn exec_idiv(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let divisor = read_operand(cpu, mem, instr, 0);
    let bits = operand_size(instr, 0) * 8;

    if divisor == 0 {
        println!("[CPU] Division by zero at 0x{:X}", cpu.rip);
        return;
    }

    match bits {
        32 => {
            let edx = cpu.get_reg(Register::EDX) as u32;
            let eax = cpu.get_reg(Register::EAX) as u32;
            let dividend = ((edx as i64) << 32) | (eax as i64);
            let d = divisor as i32 as i64;
            cpu.set_reg(Register::EAX, (dividend / d) as u32 as u64);
            cpu.set_reg(Register::EDX, (dividend % d) as u32 as u64);
        }
        64 => {
            let rdx = cpu.get_reg64(Register::RDX) as i64 as i128;
            let rax = cpu.get_reg64(Register::RAX) as i64 as i128;
            let dividend = (rdx << 64) | (rax as u64 as i128);
            let d = divisor as i64 as i128;
            cpu.set_reg64(Register::RAX, (dividend / d) as u64);
            cpu.set_reg64(Register::RDX, (dividend % d) as u64);
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Logic
// ---------------------------------------------------------------------------

fn exec_and(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let b = read_operand(cpu, mem, instr, 1);
    let bits = dest_size(instr) * 8;
    let result = a & b;
    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    cpu.set_flag(FLAG_CF, false);
    cpu.set_flag(FLAG_OF, false);
}

fn exec_or(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let b = read_operand(cpu, mem, instr, 1);
    let bits = dest_size(instr) * 8;
    let result = a | b;
    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    cpu.set_flag(FLAG_CF, false);
    cpu.set_flag(FLAG_OF, false);
}

fn exec_xor(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let b = read_operand(cpu, mem, instr, 1);
    let bits = dest_size(instr) * 8;
    let result = a ^ b;
    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    cpu.set_flag(FLAG_CF, false);
    cpu.set_flag(FLAG_OF, false);
}

fn exec_not(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    write_operand(cpu, mem, instr, 0, !a);
    // NOT does not affect flags
}

fn exec_test(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let b = read_operand(cpu, mem, instr, 1);
    let bits = dest_size(instr) * 8;
    let result = a & b;
    cpu.update_zf_sf(result, bits);
    cpu.set_flag(FLAG_CF, false);
    cpu.set_flag(FLAG_OF, false);
}

fn exec_cmp(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let b = read_operand(cpu, mem, instr, 1);
    let bits = dest_size(instr) * 8;
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let result = a.wrapping_sub(b) & mask;
    cpu.update_zf_sf(result, bits);
    cpu.set_flag(FLAG_CF, (a & mask) < (b & mask));
    let sign_bit = 1u64 << (bits - 1);
    let of = ((a ^ b) & (a ^ result) & sign_bit) != 0;
    cpu.set_flag(FLAG_OF, of);
}

// ---------------------------------------------------------------------------
// Shifts and rotates
// ---------------------------------------------------------------------------

fn exec_shl(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let count = (read_operand(cpu, mem, instr, 1) & 0x3F) as u32;
    let bits = dest_size(instr) * 8;
    if count == 0 { return; }
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let result = a.wrapping_shl(count) & mask;
    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    // CF = last bit shifted out
    let cf = (a >> (bits - count)) & 1 != 0;
    cpu.set_flag(FLAG_CF, cf);
}

fn exec_shr(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let count = (read_operand(cpu, mem, instr, 1) & 0x3F) as u32;
    let bits = dest_size(instr) * 8;
    if count == 0 { return; }
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let result = (a & mask) >> count;
    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    let cf = (a >> (count - 1)) & 1 != 0;
    cpu.set_flag(FLAG_CF, cf);
}

fn exec_sar(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let count = (read_operand(cpu, mem, instr, 1) & 0x3F) as u32;
    let bits = dest_size(instr) * 8;
    if count == 0 { return; }

    let result = match bits {
        8 => ((a as u8 as i8) >> count.min(7)) as u8 as u64,
        16 => ((a as u16 as i16) >> count.min(15)) as u16 as u64,
        32 => ((a as u32 as i32) >> count.min(31)) as u32 as u64,
        64 => ((a as i64) >> count.min(63)) as u64,
        _ => a,
    };

    write_operand(cpu, mem, instr, 0, result);
    cpu.update_zf_sf(result, bits);
    let cf = (a >> (count - 1)) & 1 != 0;
    cpu.set_flag(FLAG_CF, cf);
}

fn exec_rol(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let count = read_operand(cpu, mem, instr, 1) & 0x3F;
    let bits = dest_size(instr) * 8;
    if count == 0 { return; }
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let shift = (count % bits as u64) as u32;
    let result = ((a << shift) | (a >> (bits - shift))) & mask;
    write_operand(cpu, mem, instr, 0, result);
    cpu.set_flag(FLAG_CF, result & 1 != 0);
}

fn exec_ror(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let count = read_operand(cpu, mem, instr, 1) & 0x3F;
    let bits = dest_size(instr) * 8;
    if count == 0 { return; }
    let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let shift = (count % bits as u64) as u32;
    let result = ((a >> shift) | (a << (bits - shift))) & mask;
    write_operand(cpu, mem, instr, 0, result);
    cpu.set_flag(FLAG_CF, (result >> (bits - 1)) & 1 != 0);
}

// ---------------------------------------------------------------------------
// Control flow
// ---------------------------------------------------------------------------

fn exec_call(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) -> bool {
    let next_rip = cpu.rip + instr.len() as u64;

    // Push return address
    let rsp = cpu.get_reg64(Register::RSP) - 8;
    cpu.set_reg64(Register::RSP, rsp);
    mem.write_u64(rsp, next_rip);

    // Get target
    let target = match instr.op_kind(0) {
        OpKind::NearBranch16 => instr.near_branch16() as u64,
        OpKind::NearBranch32 => instr.near_branch32() as u64,
        OpKind::NearBranch64 => instr.near_branch64(),
        OpKind::Register => cpu.get_reg(instr.op_register(0)),
        OpKind::Memory => {
            let addr = calc_mem_addr(cpu, mem, instr);
            mem.read_u64(addr)
        }
        _ => {
            eprintln!("[CPU] Unsupported CALL operand: {:?}", instr.op_kind(0));
            return false;
        }
    };

    cpu.rip = target;
    true
}

fn exec_ret(cpu: &mut CpuState, mem: &mut VirtualMemory, _instr: &Instruction) {
    let rsp = cpu.get_reg64(Register::RSP);
    let return_addr = mem.read_u64(rsp);
    cpu.set_reg64(Register::RSP, rsp + 8);
    cpu.rip = return_addr;
}

fn exec_jmp(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let target = match instr.op_kind(0) {
        OpKind::NearBranch16 => instr.near_branch16() as u64,
        OpKind::NearBranch32 => instr.near_branch32() as u64,
        OpKind::NearBranch64 => instr.near_branch64(),
        OpKind::Register => cpu.get_reg(instr.op_register(0)),
        OpKind::Memory => {
            let addr = calc_mem_addr(cpu, mem, instr);
            mem.read_u64(addr)
        }
        _ => {
            eprintln!("[CPU] Unsupported JMP operand: {:?}", instr.op_kind(0));
            return;
        }
    };
    cpu.rip = target;
}

fn eval_condition(cpu: &CpuState, cc: ConditionCode) -> bool {
    let zf = cpu.get_flag(FLAG_ZF);
    let cf = cpu.get_flag(FLAG_CF);
    let sf = cpu.get_flag(FLAG_SF);
    let of = cpu.get_flag(FLAG_OF);

    match cc {
        ConditionCode::e => zf,
        ConditionCode::ne => !zf,
        ConditionCode::b => cf,
        ConditionCode::ae => !cf,
        ConditionCode::a => !cf && !zf,
        ConditionCode::be => cf || zf,
        ConditionCode::l => sf != of,
        ConditionCode::ge => sf == of,
        ConditionCode::g => !zf && sf == of,
        ConditionCode::le => zf || sf != of,
        ConditionCode::s => sf,
        ConditionCode::ns => !sf,
        ConditionCode::o => of,
        ConditionCode::no => !of,
        ConditionCode::p => false,  // PF not tracked, assume not set
        ConditionCode::np => true,
        _ => {
            eprintln!("[CPU] Unknown condition code: {:?}", cc);
            false
        }
    }
}

fn is_jcc(m: Mnemonic) -> bool {
    matches!(m,
        Mnemonic::Je | Mnemonic::Jne | Mnemonic::Ja | Mnemonic::Jae |
        Mnemonic::Jb | Mnemonic::Jbe | Mnemonic::Jg | Mnemonic::Jge |
        Mnemonic::Jl | Mnemonic::Jle | Mnemonic::Js | Mnemonic::Jns |
        Mnemonic::Jo | Mnemonic::Jno | Mnemonic::Jp | Mnemonic::Jnp |
        Mnemonic::Jcxz | Mnemonic::Jecxz | Mnemonic::Jrcxz |
        Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne
    )
}

fn exec_jcc(cpu: &mut CpuState, _mem: &mut VirtualMemory, instr: &Instruction) {
    let taken = match instr.mnemonic() {
        Mnemonic::Jrcxz => cpu.get_reg64(Register::RCX) == 0,
        Mnemonic::Jecxz => cpu.get_reg(Register::ECX) as u32 == 0,
        Mnemonic::Jcxz => cpu.get_reg(Register::CX) as u16 == 0,
        Mnemonic::Loop => {
            let rcx = cpu.get_reg64(Register::RCX).wrapping_sub(1);
            cpu.set_reg64(Register::RCX, rcx);
            rcx != 0
        }
        Mnemonic::Loope => {
            let rcx = cpu.get_reg64(Register::RCX).wrapping_sub(1);
            cpu.set_reg64(Register::RCX, rcx);
            rcx != 0 && cpu.get_flag(FLAG_ZF)
        }
        Mnemonic::Loopne => {
            let rcx = cpu.get_reg64(Register::RCX).wrapping_sub(1);
            cpu.set_reg64(Register::RCX, rcx);
            rcx != 0 && !cpu.get_flag(FLAG_ZF)
        }
        _ => eval_condition(cpu, instr.condition_code()),
    };

    if taken {
        let target = match instr.op_kind(0) {
            OpKind::NearBranch16 => instr.near_branch16() as u64,
            OpKind::NearBranch32 => instr.near_branch32() as u64,
            OpKind::NearBranch64 => instr.near_branch64(),
            _ => {
                eprintln!("[CPU] Unsupported Jcc operand: {:?}", instr.op_kind(0));
                return;
            }
        };
        cpu.rip = target;
    } else {
        cpu.rip += instr.len() as u64;
    }
}

fn is_cmovcc(m: Mnemonic) -> bool {
    matches!(m,
        Mnemonic::Cmove | Mnemonic::Cmovne | Mnemonic::Cmova | Mnemonic::Cmovae |
        Mnemonic::Cmovb | Mnemonic::Cmovbe | Mnemonic::Cmovg | Mnemonic::Cmovge |
        Mnemonic::Cmovl | Mnemonic::Cmovle | Mnemonic::Cmovs | Mnemonic::Cmovns |
        Mnemonic::Cmovo | Mnemonic::Cmovno | Mnemonic::Cmovp | Mnemonic::Cmovnp
    )
}

fn exec_cmovcc(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    if eval_condition(cpu, instr.condition_code()) {
        let val = read_operand(cpu, mem, instr, 1);
        write_operand(cpu, mem, instr, 0, val);
    }
}

fn exec_setcc(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let val = if eval_condition(cpu, instr.condition_code()) { 1u64 } else { 0u64 };
    write_operand(cpu, mem, instr, 0, val);
}

// ---------------------------------------------------------------------------
// String operations
// ---------------------------------------------------------------------------

fn exec_stos(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let element_size: u64 = match instr.mnemonic() {
        Mnemonic::Stosb => 1,
        Mnemonic::Stosw => 2,
        Mnemonic::Stosd => 4,
        Mnemonic::Stosq => 8,
        _ => unreachable!(),
    };

    let repeat = instr.has_rep_prefix() || instr.has_repe_prefix();
    let df = cpu.get_flag(FLAG_DF);
    let delta: i64 = if df { -(element_size as i64) } else { element_size as i64 };

    let iterations = if repeat {
        cpu.get_reg64(Register::RCX)
    } else {
        1
    };

    let rax = cpu.get_reg64(Register::RAX);

    for _ in 0..iterations {
        let rdi = cpu.get_reg64(Register::RDI);
        match element_size {
            1 => mem.write_u8(rdi, rax as u8),
            2 => mem.write_u16(rdi, rax as u16),
            4 => mem.write_u32(rdi, rax as u32),
            8 => mem.write_u64(rdi, rax),
            _ => {}
        }
        cpu.set_reg64(Register::RDI, rdi.wrapping_add(delta as u64));
    }

    if repeat {
        cpu.set_reg64(Register::RCX, 0);
    }
}

fn exec_movs(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let element_size: u64 = match instr.mnemonic() {
        Mnemonic::Movsb => 1,
        Mnemonic::Movsw => 2,
        Mnemonic::Movsd => 4,
        Mnemonic::Movsq => 8,
        _ => unreachable!(),
    };

    let repeat = instr.has_rep_prefix() || instr.has_repe_prefix();
    let df = cpu.get_flag(FLAG_DF);
    let delta: i64 = if df { -(element_size as i64) } else { element_size as i64 };

    let iterations = if repeat { cpu.get_reg64(Register::RCX) } else { 1 };

    for _ in 0..iterations {
        let rsi = cpu.get_reg64(Register::RSI);
        let rdi = cpu.get_reg64(Register::RDI);
        let val = match element_size {
            1 => mem.read_u8(rsi) as u64,
            2 => mem.read_u16(rsi) as u64,
            4 => mem.read_u32(rsi) as u64,
            8 => mem.read_u64(rsi),
            _ => 0,
        };
        match element_size {
            1 => mem.write_u8(rdi, val as u8),
            2 => mem.write_u16(rdi, val as u16),
            4 => mem.write_u32(rdi, val as u32),
            8 => mem.write_u64(rdi, val),
            _ => {}
        }
        cpu.set_reg64(Register::RSI, rsi.wrapping_add(delta as u64));
        cpu.set_reg64(Register::RDI, rdi.wrapping_add(delta as u64));
    }

    if repeat {
        cpu.set_reg64(Register::RCX, 0);
    }
}

fn exec_lods(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let element_size: u64 = match instr.mnemonic() {
        Mnemonic::Lodsb => 1,
        Mnemonic::Lodsw => 2,
        Mnemonic::Lodsd => 4,
        Mnemonic::Lodsq => 8,
        _ => unreachable!(),
    };

    let df = cpu.get_flag(FLAG_DF);
    let delta: i64 = if df { -(element_size as i64) } else { element_size as i64 };

    let rsi = cpu.get_reg64(Register::RSI);
    let val = match element_size {
        1 => mem.read_u8(rsi) as u64,
        2 => mem.read_u16(rsi) as u64,
        4 => mem.read_u32(rsi) as u64,
        8 => mem.read_u64(rsi),
        _ => 0,
    };

    match element_size {
        1 => cpu.set_reg(Register::AL, val),
        2 => cpu.set_reg(Register::AX, val),
        4 => cpu.set_reg(Register::EAX, val),
        8 => cpu.set_reg64(Register::RAX, val),
        _ => {}
    }

    cpu.set_reg64(Register::RSI, rsi.wrapping_add(delta as u64));
}

fn exec_scas(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let element_size: u64 = match instr.mnemonic() {
        Mnemonic::Scasb => 1,
        Mnemonic::Scasw => 2,
        Mnemonic::Scasd => 4,
        Mnemonic::Scasq => 8,
        _ => unreachable!(),
    };

    let repne = instr.has_repne_prefix();
    let repe = instr.has_rep_prefix() || instr.has_repe_prefix();
    let df = cpu.get_flag(FLAG_DF);
    let delta: i64 = if df { -(element_size as i64) } else { element_size as i64 };
    let bits = (element_size * 8) as u32;

    let max_iters = if repne || repe {
        cpu.get_reg64(Register::RCX)
    } else {
        1
    };

    let rax = cpu.get_reg64(Register::RAX);

    for i in 0..max_iters {
        let rdi = cpu.get_reg64(Register::RDI);
        let val = match element_size {
            1 => mem.read_u8(rdi) as u64,
            2 => mem.read_u16(rdi) as u64,
            4 => mem.read_u32(rdi) as u64,
            8 => mem.read_u64(rdi),
            _ => 0,
        };

        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let a = rax & mask;
        let b = val & mask;
        let result = a.wrapping_sub(b) & mask;
        cpu.update_zf_sf(result, bits);
        cpu.set_flag(FLAG_CF, a < b);
        let sign_bit = 1u64 << (bits - 1);
        cpu.set_flag(FLAG_OF, ((a ^ b) & (a ^ result) & sign_bit) != 0);

        cpu.set_reg64(Register::RDI, rdi.wrapping_add(delta as u64));

        if repne || repe {
            cpu.set_reg64(Register::RCX, max_iters - i - 1);
        }

        if repne && cpu.get_flag(FLAG_ZF) { break; }
        if repe && !cpu.get_flag(FLAG_ZF) { break; }
    }
}

// ---------------------------------------------------------------------------
// Bit operations
// ---------------------------------------------------------------------------

fn exec_bswap(cpu: &mut CpuState, instr: &Instruction) {
    let reg = instr.op_register(0);
    let val = cpu.get_reg(reg);
    let bits = cpu::register_size(reg) * 8;
    let result = match bits {
        32 => (val as u32).swap_bytes() as u64,
        64 => val.swap_bytes(),
        _ => val,
    };
    cpu.set_reg(reg, result);
}

fn exec_bt(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let a = read_operand(cpu, mem, instr, 0);
    let bit = read_operand(cpu, mem, instr, 1);
    let bits = dest_size(instr) * 8;
    let bit_pos = bit % bits as u64;
    cpu.set_flag(FLAG_CF, (a >> bit_pos) & 1 != 0);
}

fn exec_bsf(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let src = read_operand(cpu, mem, instr, 1);
    if src == 0 {
        cpu.set_flag(FLAG_ZF, true);
    } else {
        cpu.set_flag(FLAG_ZF, false);
        write_operand(cpu, mem, instr, 0, src.trailing_zeros() as u64);
    }
}

fn exec_bsr(cpu: &mut CpuState, mem: &mut VirtualMemory, instr: &Instruction) {
    let src = read_operand(cpu, mem, instr, 1);
    let bits = operand_size(instr, 1) * 8;
    if src == 0 {
        cpu.set_flag(FLAG_ZF, true);
    } else {
        cpu.set_flag(FLAG_ZF, false);
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let val = src & mask;
        write_operand(cpu, mem, instr, 0, (63 - val.leading_zeros()) as u64);
    }
}
