use std::collections::{BTreeMap, BTreeSet};
use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter, Instruction};

use crate::colors::*;
use crate::cpu::CpuState;
use crate::memory::VirtualMemory;
use crate::pe_env::{self, CODE_BASE, STACK_BASE, STACK_SIZE, TEB_BASE, SENTINEL_RETURN};
use crate::api_handler::{ApiDispatch, DispatchResult};
use crate::instructions;

const MAX_INSTRUCTIONS: u64 = 10_000_000;
const MAX_API_CALLS: usize = 256;
const UNMAPPED_READ_HALT_THRESHOLD: u64 = 100;

pub struct Emulator {
    pub cpu: CpuState,
    pub mem: VirtualMemory,
    pub api: ApiDispatch,
    pub instruction_count: u64,
    pub trace: bool,
    pub stop_reason: String,
    pub code_end: u64,
}

impl Emulator {
    pub fn new(shellcode: &[u8], trace: bool) -> Self {
        let mut mem = VirtualMemory::new();

        let api_map = pe_env::build_environment(&mut mem);

        mem.alloc_region(CODE_BASE, shellcode.len());
        mem.write_bytes(CODE_BASE, shellcode);

        let mut cpu = CpuState::new();
        cpu.rip = CODE_BASE;
        cpu.gs_base = TEB_BASE;

        let stack_top = STACK_BASE + STACK_SIZE as u64 - 0x10;
        cpu.set_reg64(iced_x86::Register::RSP, stack_top);
        cpu.set_reg64(iced_x86::Register::RBP, stack_top);

        let rsp = stack_top - 8;
        cpu.set_reg64(iced_x86::Register::RSP, rsp);
        mem.write_u64(rsp, SENTINEL_RETURN);

        let api = ApiDispatch::new(api_map);

        Self {
            cpu,
            mem,
            api,
            instruction_count: 0,
            trace,
            stop_reason: String::new(),
            code_end: CODE_BASE + shellcode.len() as u64,
        }
    }

    pub fn run(&mut self) {
        let mut formatter = NasmFormatter::new();

        loop {
            if self.instruction_count >= MAX_INSTRUCTIONS {
                self.stop_reason = format!("Maximum instruction count reached ({})", MAX_INSTRUCTIONS);
                break;
            }

            let rip = self.cpu.rip;

            if rip == SENTINEL_RETURN {
                self.stop_reason = "Shellcode returned (hit sentinel address)".to_string();
                break;
            }

            if let Some(result) = self.api.try_dispatch(rip, &mut self.cpu, &mut self.mem) {
                self.mem.reset_unmapped_reads();
                self.instruction_count += 1;
                match result {
                    DispatchResult::Stop(reason) => {
                        self.stop_reason = format!("{} called", reason);
                        break;
                    }
                    DispatchResult::Continue => {
                        if self.api.call_log.len() >= MAX_API_CALLS {
                            self.stop_reason = format!(
                                "Maximum API call count reached ({}) — possible retry loop",
                                MAX_API_CALLS
                            );
                            break;
                        }
                        continue;
                    }
                }
            }

            // Detect execution outside shellcode bounds or in unmapped memory
            if rip < CODE_BASE || rip >= self.code_end {
                if self.mem.is_mapped(rip) {
                    // RIP is in a mapped region but outside the shellcode (e.g. stack, PE headers)
                    self.stop_reason = format!("Execution escaped shellcode bounds (RIP=0x{:X})", rip);
                } else {
                    self.stop_reason = format!("Execution reached unmapped memory at 0x{:X}", rip);
                }
                break;
            }

            let code_bytes = self.mem.read_bytes(rip, 15);

            let mut decoder = Decoder::with_ip(64, &code_bytes, rip, DecoderOptions::NONE);
            let mut instr = Instruction::default();

            if !decoder.can_decode() {
                self.stop_reason = format!("Cannot decode at 0x{:X}", rip);
                break;
            }

            decoder.decode_out(&mut instr);

            if instr.is_invalid() {
                self.stop_reason = format!("Invalid instruction at 0x{:X}", rip);
                break;
            }

            if self.trace {
                let mut output = String::new();
                formatter.format(&instr, &mut output);
                println!("  {DIM}0x{:08X}:{RESET} {}", rip, output);
            }

            let advances_rip = !is_control_flow(instr.mnemonic());

            if advances_rip {
                self.cpu.rip = rip + instr.len() as u64;
            }

            if !instructions::execute(&mut self.cpu, &mut self.mem, &instr) {
                self.stop_reason = format!("Execution stopped at 0x{:X}", rip);
                break;
            }

            if self.mem.unmapped_read_count() >= UNMAPPED_READ_HALT_THRESHOLD {
                self.stop_reason = format!(
                    "Excessive unmapped memory reads (runaway execution at 0x{:X})", rip
                );
                break;
            }

            self.instruction_count += 1;
        }
    }

    pub fn print_report(&self) {
        let findings = &self.api.findings;
        let bar = format!("{DIM}{}{RESET}", "=".repeat(80));
        let thin = format!("{DIM}{}{RESET}", "-".repeat(80));

        println!();
        println!("{bar}");
        println!("{BOLD}{BWHITE}                         SHELLCODE ANALYSIS REPORT{RESET}");
        println!("{bar}");
        println!();

        // --- Overview ---
        println!("{BOLD}{BWHITE}OVERVIEW{RESET}");
        println!("  Instructions executed : {BWHITE}{}{RESET}", self.instruction_count);
        println!("  API calls made        : {BWHITE}{}{RESET}", self.api.call_log.len());
        println!("  Stop reason           : {YELLOW}{}{RESET}", self.stop_reason);
        println!();

        // --- Network Indicators ---
        let has_network = !findings.connections.is_empty() || !findings.dns_lookups.is_empty() || !findings.urls.is_empty();
        if has_network {
            println!("{thin}");
            println!("{BOLD}{BRED}NETWORK INDICATORS{RESET}");
            println!("{thin}");

            if !findings.connections.is_empty() {
                println!();
                println!("  {BOLD}Connections:{RESET}");
                let mut seen = BTreeSet::new();
                for (direction, addr) in &findings.connections {
                    if seen.insert((direction, addr)) {
                        println!("    {DIM}[{:<10}]{RESET} {BRED}{BOLD}{}{RESET}", direction, addr);
                    }
                }
            }

            if !findings.dns_lookups.is_empty() {
                println!();
                println!("  {BOLD}DNS Lookups:{RESET}");
                let mut seen = BTreeSet::new();
                for name in &findings.dns_lookups {
                    if seen.insert(name) {
                        println!("    {BRED}{}{RESET}", name);
                    }
                }
            }

            if !findings.urls.is_empty() {
                println!();
                println!("  {BOLD}URLs:{RESET}");
                let mut seen = BTreeSet::new();
                for url in &findings.urls {
                    if seen.insert(url) {
                        println!("    {BRED}{}{RESET}", url);
                    }
                }
            }
            println!();
        }

        // --- Process Activity ---
        if !findings.processes.is_empty() {
            println!("{thin}");
            println!("{BOLD}{BMAGENTA}PROCESS ACTIVITY{RESET}");
            println!("{thin}");
            println!();
            let mut seen = BTreeSet::new();
            for (api, cmd) in &findings.processes {
                if seen.insert((api, cmd)) {
                    println!("  {DIM}[{}]{RESET} {BMAGENTA}{BOLD}{}{RESET}", api, cmd);
                }
            }
            println!();
        }

        // --- DLLs Loaded ---
        if !findings.dlls_loaded.is_empty() {
            println!("{thin}");
            println!("{BOLD}{BBLUE}DYNAMICALLY LOADED DLLS{RESET}");
            println!("{thin}");
            println!();
            let mut seen = BTreeSet::new();
            for name in &findings.dlls_loaded {
                if seen.insert(name) {
                    println!("  {BBLUE}{}{RESET}", name);
                }
            }
            println!();
        }

        // --- API Calls by DLL ---
        println!("{thin}");
        println!("{BOLD}{BCYAN}API CALLS BY DLL{RESET}");
        println!("{thin}");

        let mut dll_calls: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for call in &self.api.call_log {
            dll_calls.entry(&call.dll_name)
                .or_default()
                .push(&call.func_name);
        }

        for (dll, funcs) in &dll_calls {
            println!();
            println!("  {BOLD}{BLUE}{}:{RESET}", dll);
            let mut func_counts: BTreeMap<&str, usize> = BTreeMap::new();
            for f in funcs {
                *func_counts.entry(f).or_default() += 1;
            }
            for (func, count) in &func_counts {
                if *count > 1 {
                    println!("    {BCYAN}{}{RESET} {DIM}(x{}){RESET}", func, count);
                } else {
                    println!("    {BCYAN}{}{RESET}", func);
                }
            }
        }
        println!();

        // --- Full API Call Trace ---
        println!("{thin}");
        println!("{BOLD}{BWHITE}FULL API CALL TRACE{RESET}");
        println!("{thin}");
        println!();

        let total = self.api.call_log.len();
        let max_trace = 50;
        let display_count = total.min(max_trace);

        for (i, call) in self.api.call_log.iter().take(display_count).enumerate() {
            let num = format!("{DIM}{:<4}{RESET}", i + 1);
            let dll = format!("{BLUE}{}{RESET}", call.dll_name);
            let func = format!("{BCYAN}{}{RESET}", call.func_name);
            if call.params.is_empty() {
                println!("  {num} {dll}!{func}()");
            } else {
                println!("  {num} {dll}!{func}({GREEN}{}{RESET})", call.params);
            }
        }

        if total > max_trace {
            println!("  {DIM}... ({} more calls, {} total){RESET}", total - max_trace, total);
        }

        println!();
        println!("{bar}");
    }
}

fn is_control_flow(m: iced_x86::Mnemonic) -> bool {
    use iced_x86::Mnemonic::*;
    matches!(m,
        Call | Ret | Jmp |
        Je | Jne | Ja | Jae | Jb | Jbe | Jg | Jge | Jl | Jle |
        Js | Jns | Jo | Jno | Jp | Jnp |
        Jcxz | Jecxz | Jrcxz |
        Loop | Loope | Loopne
    )
}
