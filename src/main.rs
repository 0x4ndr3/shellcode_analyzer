mod cpu;
mod memory;
mod pe_env;
mod api_handler;
mod instructions;
mod emulator;
mod colors;

use std::env;
use std::fs;
use std::process;

fn main() {
    // Enable ANSI color support on Windows
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn GetStdHandle(nStdHandle: u32) -> *mut core::ffi::c_void;
            fn GetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, lpMode: *mut u32) -> i32;
            fn SetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, dwMode: u32) -> i32;
        }
        const STD_OUTPUT_HANDLE: u32 = 0xFFFFFFF5u32;
        unsafe {
            let handle = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut mode: u32 = 0;
            GetConsoleMode(handle, &mut mode);
            SetConsoleMode(handle, mode | 0x0004);
        }
    }

    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        eprintln!("Usage: {} <shellcode_file> [--trace]", args[0]);
        eprintln!();
        eprintln!("  shellcode_file  Path to raw shellcode binary");
        eprintln!("  --trace         Print each instruction as it executes");
        process::exit(1);
    }

    let shellcode_path = &args[1];
    let trace = args.iter().any(|a| a == "--trace");

    let shellcode = match fs::read(shellcode_path) {
        Ok(data) => data,
        Err(e) => {
            eprintln!("Error reading '{}': {}", shellcode_path, e);
            process::exit(1);
        }
    };

    println!("{}[*]{} Loaded {} bytes of shellcode from '{}{}{}'",
        colors::BCYAN, colors::RESET, shellcode.len(),
        colors::BWHITE, shellcode_path, colors::RESET);
    println!("{}[*]{} Code base: {}0x{:X}{}",
        colors::BCYAN, colors::RESET,
        colors::CYAN, pe_env::CODE_BASE, colors::RESET);
    println!("{}[*]{} Trace: {}{}{}",
        colors::BCYAN, colors::RESET,
        colors::BWHITE, if trace { "enabled" } else { "disabled" }, colors::RESET);
    println!();

    let mut emu = emulator::Emulator::new(&shellcode, trace);
    emu.run();
    emu.print_report();
}
