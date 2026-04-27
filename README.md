# Shellcode Emulator

A minimalistic x86-64 Windows shellcode emulator written in Rust. It executes raw shellcode in an emulated environment and reports which Windows API calls were made, including their parameters, network connections, process launches, and loaded DLLs.

## Purpose

Shellcode samples typically resolve Windows API functions dynamically at runtime by crawling the Process Environment Block (PEB) and hashing export names from loaded DLLs. This makes static analysis difficult since there are no imports to inspect.

This emulator solves that by providing a fake but structurally accurate Windows environment — TEB, PEB, LDR linked lists, and PE export tables with real API names — so the shellcode's own resolution logic works naturally, regardless of which hashing algorithm it uses. When the shellcode calls a resolved API, the emulator intercepts it and logs the call with full parameters.

## Features

- **PEB crawling support** — TEB, PEB, PEB_LDR_DATA, and LDR_DATA_TABLE_ENTRY structures linked as circular doubly-linked lists, matching the real x64 Windows layout
- **PE export tables** — Fake PE images for kernel32.dll, ntdll.dll, and ws2_32.dll with real API name strings so any hash-based resolution technique works
- **API interception** — Each export maps to a unique stub address; when the shellcode calls one, it is intercepted and logged with decoded parameters
- **Parameter decoding** — Typed parameter signatures for 100+ APIs: strings (ANSI/wide) are dereferenced, `sockaddr_in` is decoded to IP:port, handles and flags shown as hex
- **Structured findings** — Automatically extracts network indicators (IPs, ports, DNS lookups), launched processes, and dynamically loaded DLLs
- **Colored output** — ANSI-colored live trace and final report for quick visual triage
- **~35 x64 instruction mnemonics** — Enough for typical shellcode: MOV, LEA, PUSH/POP, CALL/RET, JMP, Jcc, CMP, TEST, XOR, ADD, SUB, SHL/SHR/ROR/ROL, REP STOS/MOVS, CMOV, SCAS, and more
- **Extensible** — Adding a new API handler is a single function + one-line registration

## Building

Requires Rust (stable). No external C dependencies.

```
cargo build --release
```

## Usage

```
shellcode_emulator <shellcode_file> [--trace]
```

- `shellcode_file` — Path to a raw shellcode binary (not PE, not ELF — just the code bytes)
- `--trace` — Print every instruction as it executes (verbose)

### Example

```
cargo run --release -- samples/reverse_shell.bin
```

Output during emulation shows each API call as it happens:

```
[API] kernel32.dll!LoadLibraryA(lpLibFileName="ws2_32.dll")
[API] kernel32.dll!GetProcAddress(hModule=0x74000000, lpProcName="WSAStartup")
[API] ws2_32.dll!WSAStartup(wVersionRequired=0x202, lpWSAData=0x7FFE0)
[API] ws2_32.dll!socket(af=2, type=1, protocol=6)
[API] ws2_32.dll!connect(s=0x1234, name=192.168.1.100:4444, namelen=16)
[API] kernel32.dll!CreateProcessA(lpApplicationName=NULL, lpCommandLine="cmd.exe", ...)
[API] kernel32.dll!WaitForSingleObject(hHandle=0x5678, dwMilliseconds=-1)
```

After emulation stops, a final report is printed:

```
================================================================================
                         SHELLCODE ANALYSIS REPORT
================================================================================

OVERVIEW
  Instructions executed : 4821
  API calls made        : 12
  Stop reason           : kernel32.dll!WaitForSingleObject called

--------------------------------------------------------------------------------
NETWORK INDICATORS
--------------------------------------------------------------------------------

  Connections:
    [connect   ] 192.168.1.100:4444

--------------------------------------------------------------------------------
PROCESS ACTIVITY
--------------------------------------------------------------------------------

  [CreateProcessA] cmd.exe

--------------------------------------------------------------------------------
DYNAMICALLY LOADED DLLS
--------------------------------------------------------------------------------

  ws2_32.dll

--------------------------------------------------------------------------------
API CALLS BY DLL
--------------------------------------------------------------------------------

  kernel32.dll:
    CreateProcessA
    GetProcAddress (x3)
    LoadLibraryA
    VirtualAlloc
    WaitForSingleObject

  ws2_32.dll:
    WSAStartup
    connect
    socket

--------------------------------------------------------------------------------
FULL API CALL TRACE
--------------------------------------------------------------------------------

  1    kernel32.dll!LoadLibraryA(lpLibFileName="ws2_32.dll")
  2    kernel32.dll!GetProcAddress(hModule=0x74000000, lpProcName="WSAStartup")
  ...

================================================================================
```

## Architecture

```
src/
  main.rs           CLI entry point, loads shellcode
  emulator.rs       Fetch-decode-execute loop, report generation
  cpu.rs            Register file (RAX-R15, RIP, RFLAGS, GS base)
  memory.rs         Region-based virtual memory
  instructions.rs   Instruction execution (~35 mnemonics)
  pe_env.rs         TEB/PEB/LDR/PE export table construction
  api_handler.rs    API dispatch, parameter signatures, handlers, findings
  colors.rs         ANSI color constants
```

### Memory Layout

| Address | Region |
|---|---|
| `0x0001_0000` | Shellcode (code) |
| `0x0007_0000` | Stack (64 KB) |
| `0x000E_0000` | TEB (gs base) |
| `0x000F_0000` | PEB |
| `0x000F_1000` | PEB_LDR_DATA |
| `0x000F_2000` | LDR_DATA_TABLE_ENTRY array |
| `0x000F_3000` | Unicode string pool |
| `0x7000_0000` | kernel32.dll fake PE |
| `0x7400_0000` | ws2_32.dll fake PE |
| `0x7700_0000` | ntdll.dll fake PE |

### Emulated DLLs and Exports

- **kernel32.dll** — 45 exports (LoadLibrary, GetProcAddress, VirtualAlloc, CreateProcess, etc.)
- **ntdll.dll** — 20 exports (NtAllocateVirtualMemory, NtCreateThreadEx, RtlMoveMemory, etc.)
- **ws2_32.dll** — 44 exports (socket, connect, send, recv, WSAStartup, gethostbyname, etc.)

### Active API Handlers

These APIs have actual emulation logic beyond just logging:

| API | Behavior |
|---|---|
| `LoadLibraryA` / `LoadLibraryW` | Returns the base address of a known DLL |
| `GetProcAddress` | Looks up the export and returns its stub address |
| `VirtualAlloc` | Allocates a real memory region in the emulator |
| `VirtualProtect` | Returns success (no-op) |
| `ExitProcess` | Stops emulation |
| `WaitForSingleObject` | Stops emulation |

All other APIs return 0 by default but still log their call and parameters.

## Adding New API Handlers

In `src/api_handler.rs`:

**1. Write the handler function:**

```rust
fn handle_create_file_a(cpu: &mut CpuState, mem: &mut VirtualMemory, _ctx: &ApiContext) -> u64 {
    let filename_ptr = cpu.get_reg64(Register::RCX);
    let filename = mem.read_string(filename_ptr);
    // Return a fake handle
    0xDEAD_0001
}
```

**2. Register it in `register_default_handlers()`:**

```rust
self.register_handler("kernel32.dll!CreateFileA", handle_create_file_a);
```

Parameters are already logged automatically via the signature defined in `register_param_defs()`. If you are adding a brand new export, also add it to the DLL's export list in `pe_env.rs` and add a parameter signature.

## Adding New DLLs

In `src/pe_env.rs`, add an entry to `get_dlls()`:

```rust
DllInfo {
    name: "wininet.dll",
    base: 0x7100_0000,
    exports: vec![
        "InternetOpenA",
        "InternetConnectA",
        "HttpOpenRequestA",
        // ...
    ],
},
```

Then add parameter signatures for the new exports in `api_handler.rs`:

```rust
self.register_params("wininet.dll!InternetOpenA", params![
    "lpszAgent" => StringA, "dwAccessType" => Hex,
    "lpszProxy" => StringA, "lpszProxyBypass" => StringA, "dwFlags" => Hex
]);
```

## Emulation Stop Conditions

The emulator stops when any of these occur:

- `ExitProcess`, `ExitThread`, or `WaitForSingleObject` is called
- The shellcode returns (hits the sentinel return address)
- An invalid or unimplemented instruction is encountered
- The instruction count exceeds 10 million

## Limitations

- **x64 only** — No 32-bit shellcode support
- **No FPU/SSE/AVX** — Floating point and SIMD instructions are not emulated
- **No multi-threading** — Single thread of execution
- **Simplified memory model** — No page permissions, no guard pages, no DEP
- **Limited instruction set** — ~35 mnemonics cover typical shellcode but exotic instructions will halt emulation
