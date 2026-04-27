use std::collections::HashMap;
use crate::memory::VirtualMemory;

// Memory layout constants
pub const CODE_BASE: u64 = 0x0001_0000;
pub const STACK_BASE: u64 = 0x0007_0000;
pub const STACK_SIZE: usize = 0x1_0000; // 64KB
pub const TEB_BASE: u64 = 0x000E_0000;
pub const PEB_BASE: u64 = 0x000F_0000;
pub const PEB_LDR_BASE: u64 = 0x000F_1000;
pub const LDR_ENTRIES_BASE: u64 = 0x000F_2000;
pub const STRING_POOL_BASE: u64 = 0x000F_3000;
pub const SENTINEL_RETURN: u64 = 0x0000_DEAD;

pub struct DllInfo {
    pub name: &'static str,
    pub base: u64,
    pub exports: Vec<&'static str>,
}

/// Get the list of DLLs and their exports to emulate
pub fn get_dlls() -> Vec<DllInfo> {
    vec![
        DllInfo {
            name: "kernel32.dll",
            base: 0x7000_0000,
            exports: vec![
                "CloseHandle",
                "CreateFileA",
                "CreateFileW",
                "CreateProcessA",
                "CreateProcessW",
                "CreateRemoteThread",
                "CreateThread",
                "ExitProcess",
                "ExitThread",
                "GetCurrentProcess",
                "GetFileSize",
                "GetLastError",
                "GetModuleFileNameA",
                "GetModuleHandleA",
                "GetModuleHandleW",
                "GetProcAddress",
                "GetSystemDirectoryA",
                "GetTempPathA",
                "GlobalAlloc",
                "GlobalFree",
                "HeapAlloc",
                "HeapCreate",
                "HeapFree",
                "LoadLibraryA",
                "LoadLibraryExA",
                "LoadLibraryExW",
                "LoadLibraryW",
                "LocalAlloc",
                "LocalFree",
                "OpenProcess",
                "ReadFile",
                "ReadProcessMemory",
                "SetFilePointer",
                "Sleep",
                "VirtualAlloc",
                "VirtualAllocEx",
                "VirtualFree",
                "VirtualProtect",
                "VirtualProtectEx",
                "WaitForSingleObject",
                "WinExec",
                "WriteFile",
                "WriteProcessMemory",
                "lstrlenA",
                "lstrcmpA",
                "lstrcmpiA",
            ],
        },
        DllInfo {
            name: "ntdll.dll",
            base: 0x7700_0000,
            exports: vec![
                "NtAllocateVirtualMemory",
                "NtClose",
                "NtCreateFile",
                "NtCreateSection",
                "NtCreateThreadEx",
                "NtMapViewOfSection",
                "NtOpenProcess",
                "NtProtectVirtualMemory",
                "NtQueryInformationProcess",
                "NtReadVirtualMemory",
                "NtUnmapViewOfSection",
                "NtWriteVirtualMemory",
                "RtlAllocateHeap",
                "RtlCreateHeap",
                "RtlDecompressBuffer",
                "RtlFreeHeap",
                "RtlGetVersion",
                "RtlInitUnicodeString",
                "RtlMoveMemory",
                "RtlZeroMemory",
            ],
        },
        DllInfo {
            name: "ws2_32.dll",
            base: 0x7400_0000,
            exports: vec![
                "WSAAccept",
                "WSACleanup",
                "WSAConnect",
                "WSADuplicateSocketA",
                "WSAGetLastError",
                "WSAGetOverlappedResult",
                "WSAIoctl",
                "WSARecv",
                "WSARecvFrom",
                "WSASend",
                "WSASendTo",
                "WSASetLastError",
                "WSASocketA",
                "WSASocketW",
                "WSAStartup",
                "WSAStringToAddressA",
                "WSAWaitForMultipleEvents",
                "accept",
                "bind",
                "closesocket",
                "connect",
                "freeaddrinfo",
                "getaddrinfo",
                "gethostbyname",
                "gethostname",
                "getpeername",
                "getsockname",
                "getsockopt",
                "htonl",
                "htons",
                "inet_addr",
                "inet_ntoa",
                "ioctlsocket",
                "listen",
                "ntohl",
                "ntohs",
                "recv",
                "recvfrom",
                "select",
                "send",
                "sendto",
                "setsockopt",
                "shutdown",
                "socket",
            ],
        },
        DllInfo {
            name: "user32.dll",
            base: 0x7100_0000,
            exports: vec![
                "CharNextA",
                "CloseWindow",
                "CreateWindowExA",
                "CreateWindowExW",
                "DefWindowProcA",
                "DefWindowProcW",
                "DestroyWindow",
                "DispatchMessageA",
                "DispatchMessageW",
                "FindWindowA",
                "FindWindowW",
                "GetDesktopWindow",
                "GetForegroundWindow",
                "GetKeyState",
                "GetMessageA",
                "GetMessageW",
                "GetSystemMetrics",
                "GetWindowTextA",
                "GetWindowTextW",
                "LoadCursorA",
                "LoadIconA",
                "MessageBoxA",
                "MessageBoxW",
                "MessageBoxExA",
                "MessageBoxExW",
                "PostMessageA",
                "PostMessageW",
                "PostQuitMessage",
                "RegisterClassExA",
                "RegisterClassExW",
                "SendMessageA",
                "SendMessageW",
                "SetWindowTextA",
                "SetWindowTextW",
                "ShowWindow",
                "TranslateMessage",
                "UpdateWindow",
                "wsprintfA",
                "wsprintfW",
            ],
        },
        DllInfo {
            name: "wininet.dll",
            base: 0x7200_0000,
            exports: vec![
                "CommitUrlCacheEntryA",
                "CommitUrlCacheEntryW",
                "CreateUrlCacheEntryA",
                "CreateUrlCacheEntryW",
                "DeleteUrlCacheEntryA",
                "DeleteUrlCacheEntryW",
                "DetectAutoProxyUrl",
                "FtpCommandA",
                "FtpCreateDirectoryA",
                "FtpDeleteFileA",
                "FtpFindFirstFileA",
                "FtpGetCurrentDirectoryA",
                "FtpGetFileA",
                "FtpGetFileSize",
                "FtpOpenFileA",
                "FtpPutFileA",
                "FtpRemoveDirectoryA",
                "FtpRenameFileA",
                "FtpSetCurrentDirectoryA",
                "HttpAddRequestHeadersA",
                "HttpAddRequestHeadersW",
                "HttpEndRequestA",
                "HttpOpenRequestA",
                "HttpOpenRequestW",
                "HttpQueryInfoA",
                "HttpQueryInfoW",
                "HttpSendRequestA",
                "HttpSendRequestExA",
                "HttpSendRequestExW",
                "HttpSendRequestW",
                "InternetAttemptConnect",
                "InternetCloseHandle",
                "InternetConnectA",
                "InternetConnectW",
                "InternetCrackUrlA",
                "InternetCrackUrlW",
                "InternetGetConnectedState",
                "InternetOpenA",
                "InternetOpenW",
                "InternetOpenUrlA",
                "InternetOpenUrlW",
                "InternetQueryDataAvailable",
                "InternetQueryOptionA",
                "InternetQueryOptionW",
                "InternetReadFile",
                "InternetReadFileExA",
                "InternetSetOptionA",
                "InternetSetOptionW",
                "InternetSetStatusCallbackA",
                "InternetWriteFile",
            ],
        },
    ]
}

/// ApiEntry stored in the dispatch table
#[derive(Clone)]
pub struct ApiEntry {
    pub dll_name: String,
    pub func_name: String,
}

/// Build the entire fake Windows environment in memory.
/// Returns a map of stub_address -> ApiEntry for the API dispatcher.
pub fn build_environment(mem: &mut VirtualMemory) -> HashMap<u64, ApiEntry> {
    let mut api_map: HashMap<u64, ApiEntry> = HashMap::new();
    let dlls = get_dlls();

    // Allocate regions
    mem.alloc_region(TEB_BASE, 0x1000);
    mem.alloc_region(PEB_BASE, 0x1000);
    mem.alloc_region(PEB_LDR_BASE, 0x1000);
    mem.alloc_region(LDR_ENTRIES_BASE, 0x4000); // room for multiple entries
    mem.alloc_region(STRING_POOL_BASE, 0x4000); // unicode strings
    mem.alloc_region(STACK_BASE, STACK_SIZE);

    // Small region at sentinel address so RIP reads don't fault
    mem.alloc_region(SENTINEL_RETURN, 0x10);
    // Write INT3 (0xCC) at sentinel
    mem.write_u8(SENTINEL_RETURN, 0xCC);

    // --- TEB ---
    // TEB+0x60 = pointer to PEB (x64)
    mem.write_u64(TEB_BASE + 0x60, PEB_BASE);

    // --- PEB ---
    // PEB+0x18 = pointer to PEB_LDR_DATA
    mem.write_u64(PEB_BASE + 0x18, PEB_LDR_BASE);

    // --- Build DLL images and LDR entries ---
    let mut string_cursor = STRING_POOL_BASE;
    let ldr_entry_size: u64 = 0x120; // generous size per entry

    // We build LDR_DATA_TABLE_ENTRY for each DLL
    // Then link them in circular lists (InLoadOrder, InMemoryOrder)

    let mut entry_addrs: Vec<u64> = Vec::new();

    for (i, dll) in dlls.iter().enumerate() {
        let entry_base = LDR_ENTRIES_BASE + (i as u64) * ldr_entry_size;
        entry_addrs.push(entry_base);

        // Write DLL name as UTF-16LE
        let name_addr = string_cursor;
        let name_utf16: Vec<u16> = dll.name.encode_utf16().collect();
        let name_byte_len = name_utf16.len() * 2;
        for (j, &c) in name_utf16.iter().enumerate() {
            mem.write_u16(string_cursor + (j * 2) as u64, c);
        }
        mem.write_u16(string_cursor + name_byte_len as u64, 0); // null terminator
        string_cursor += (name_byte_len + 4) as u64; // advance past string + padding
        // Align to 8
        string_cursor = (string_cursor + 7) & !7;

        // Build fake PE image for this DLL
        build_pe_image(mem, dll, &mut api_map);

        // --- Fill LDR_DATA_TABLE_ENTRY ---
        // Offsets (x64):
        //   0x00: InLoadOrderLinks (LIST_ENTRY: Flink, Blink - 16 bytes)
        //   0x10: InMemoryOrderLinks (LIST_ENTRY: 16 bytes)
        //   0x20: InInitializationOrderLinks (LIST_ENTRY: 16 bytes)
        //   0x30: DllBase (8 bytes)
        //   0x38: EntryPoint (8 bytes)
        //   0x40: SizeOfImage (4 bytes)
        //   0x48: FullDllName (UNICODE_STRING: Length u16, MaxLength u16, pad 4, Buffer ptr 8 = 16 bytes)
        //   0x58: BaseDllName (UNICODE_STRING)

        // DllBase
        mem.write_u64(entry_base + 0x30, dll.base);
        // EntryPoint (not needed, 0)
        mem.write_u64(entry_base + 0x38, 0);
        // SizeOfImage
        mem.write_u32(entry_base + 0x40, 0x10_0000);

        // FullDllName = BaseDllName for simplicity
        write_unicode_string(mem, entry_base + 0x48, name_addr, name_byte_len);
        // BaseDllName
        write_unicode_string(mem, entry_base + 0x58, name_addr, name_byte_len);
    }

    // --- Link the circular lists ---
    // InLoadOrderModuleList head is at PEB_LDR_DATA + 0x10
    // InMemoryOrderModuleList head is at PEB_LDR_DATA + 0x20
    // InInitializationOrderModuleList head is at PEB_LDR_DATA + 0x30

    let load_order_head = PEB_LDR_BASE + 0x10;
    let memory_order_head = PEB_LDR_BASE + 0x20;
    let init_order_head = PEB_LDR_BASE + 0x30;

    // For each entry, InLoadOrderLinks is at entry+0x00, InMemoryOrderLinks at entry+0x10, InInitOrder at entry+0x20

    // Link: Head -> entry[0] -> entry[1] -> ... -> Head (circular)
    link_list(mem, load_order_head, &entry_addrs, 0x00);
    link_list(mem, memory_order_head, &entry_addrs, 0x10);
    link_list(mem, init_order_head, &entry_addrs, 0x20);

    api_map
}

fn write_unicode_string(mem: &mut VirtualMemory, addr: u64, buffer: u64, byte_len: usize) {
    mem.write_u16(addr, byte_len as u16);       // Length
    mem.write_u16(addr + 2, (byte_len + 2) as u16); // MaximumLength
    // UNICODE_STRING (64-bit): Length(2) + MaxLen(2) + pad(4) + Buffer(8) = 16 bytes
    mem.write_u64(addr + 8, buffer);
}

fn link_list(mem: &mut VirtualMemory, head: u64, entries: &[u64], field_offset: u64) {
    let n = entries.len();
    if n == 0 {
        mem.write_u64(head, head);          // Flink
        mem.write_u64(head + 8, head);      // Blink
        return;
    }

    let first = entries[0] + field_offset;
    let last = entries[n - 1] + field_offset;

    mem.write_u64(head, first);             // Head.Flink
    mem.write_u64(head + 8, last);          // Head.Blink

    for i in 0..n {
        let cur = entries[i] + field_offset;
        let prev = if i == 0 { head } else { entries[i - 1] + field_offset };
        let next = if i == n - 1 { head } else { entries[i + 1] + field_offset };

        mem.write_u64(cur, next);           // Flink
        mem.write_u64(cur + 8, prev);       // Blink
    }
}

fn build_pe_image(mem: &mut VirtualMemory, dll: &DllInfo, api_map: &mut HashMap<u64, ApiEntry>) {
    let base = dll.base;
    let num_exports = dll.exports.len();

    // We need space for:
    // - DOS header (0x40 bytes min, e_lfanew at 0x3C)
    // - PE header at offset 0x80
    // - Export directory
    // - Name strings
    // - Address/Name/Ordinal tables
    // - Stub code region (each export gets 8 bytes at base + 0x10000)

    let pe_image_size: usize = 0x2_0000; // 128KB should be plenty
    mem.alloc_region(base, pe_image_size);

    // --- DOS Header ---
    mem.write_u16(base, 0x5A4D); // "MZ"
    let pe_offset: u32 = 0x80;
    mem.write_u32(base + 0x3C, pe_offset); // e_lfanew

    // --- PE Signature ---
    let pe_addr = base + pe_offset as u64;
    mem.write_u32(pe_addr, 0x0000_4550); // "PE\0\0"

    // --- IMAGE_FILE_HEADER (20 bytes at pe_addr+4) ---
    mem.write_u16(pe_addr + 4, 0x8664);  // Machine: AMD64
    mem.write_u16(pe_addr + 6, 1);        // NumberOfSections
    mem.write_u16(pe_addr + 0x10, 0xF0);  // SizeOfOptionalHeader (240 bytes for PE32+)
    mem.write_u16(pe_addr + 0x12, 0x2022); // Characteristics: DLL | EXECUTABLE

    // --- IMAGE_OPTIONAL_HEADER64 (starts at pe_addr + 0x18) ---
    let opt_hdr = pe_addr + 0x18;
    mem.write_u16(opt_hdr, 0x020B); // Magic: PE32+
    mem.write_u64(opt_hdr + 0x18, base); // ImageBase
    mem.write_u32(opt_hdr + 0x38, pe_image_size as u32); // SizeOfImage

    // DataDirectory[0] = Export Directory
    // DataDirectory starts at opt_hdr + 0x70
    let export_dir_rva: u32 = 0x1000; // We'll put the export dir at base + 0x1000
    let export_dir_size: u32 = 0x28;  // IMAGE_EXPORT_DIRECTORY is 0x28 bytes
    mem.write_u32(opt_hdr + 0x70, export_dir_rva);
    mem.write_u32(opt_hdr + 0x74, export_dir_size);

    // --- IMAGE_EXPORT_DIRECTORY at base + 0x1000 ---
    let export_dir = base + export_dir_rva as u64;

    // We lay out:
    //   Name strings starting at RVA 0x2000
    //   AddressOfFunctions at RVA 0x3000
    //   AddressOfNames at RVA 0x4000
    //   AddressOfNameOrdinals at RVA 0x5000
    //   Stub addresses: base + 0x10000 + i*8

    let names_rva_base: u32 = 0x2000;
    let addr_of_functions_rva: u32 = 0x3000;
    let addr_of_names_rva: u32 = 0x4000;
    let addr_of_ordinals_rva: u32 = 0x5000;

    mem.write_u32(export_dir + 0x14, num_exports as u32); // NumberOfFunctions
    mem.write_u32(export_dir + 0x18, num_exports as u32); // NumberOfNames
    mem.write_u32(export_dir + 0x1C, addr_of_functions_rva); // AddressOfFunctions
    mem.write_u32(export_dir + 0x20, addr_of_names_rva);     // AddressOfNames
    mem.write_u32(export_dir + 0x24, addr_of_ordinals_rva);  // AddressOfNameOrdinals

    // Write export name RVA for the DLL itself
    let dll_name_rva: u32 = 0x1100;
    mem.write_u32(export_dir + 0x0C, dll_name_rva); // Name
    mem.write_u32(export_dir + 0x10, 1); // Base (ordinal base)
    // Write DLL name string
    mem.write_bytes(base + dll_name_rva as u64, dll.name.as_bytes());
    mem.write_u8(base + dll_name_rva as u64 + dll.name.len() as u64, 0);

    // Write each export
    let mut name_cursor = names_rva_base;
    for (i, &func_name) in dll.exports.iter().enumerate() {
        // Write the function name string at name_cursor
        let name_string_rva = name_cursor;
        mem.write_bytes(base + name_string_rva as u64, func_name.as_bytes());
        mem.write_u8(base + name_string_rva as u64 + func_name.len() as u64, 0);
        name_cursor += func_name.len() as u32 + 1;
        // Align to 4
        name_cursor = (name_cursor + 3) & !3;

        // Stub address: unique address for this function
        let stub_rva: u32 = 0x10000 + (i as u32) * 8;
        let stub_addr = base + stub_rva as u64;

        // Write RET instruction at stub address (so if somehow executed it returns)
        mem.write_u8(stub_addr, 0xC3);

        // AddressOfFunctions[i] = stub_rva
        mem.write_u32(base + addr_of_functions_rva as u64 + (i * 4) as u64, stub_rva);

        // AddressOfNames[i] = name_string_rva
        mem.write_u32(base + addr_of_names_rva as u64 + (i * 4) as u64, name_string_rva);

        // AddressOfNameOrdinals[i] = i (identity mapping)
        mem.write_u16(base + addr_of_ordinals_rva as u64 + (i * 2) as u64, i as u16);

        // Register in API map
        api_map.insert(stub_addr, ApiEntry {
            dll_name: dll.name.to_string(),
            func_name: func_name.to_string(),
        });
    }
}

