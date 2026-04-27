use std::collections::HashMap;
use crate::cpu::CpuState;
use crate::memory::VirtualMemory;
use crate::pe_env::{self, ApiEntry};
use iced_x86::Register;

/// Type alias for API handler functions.
/// The handler receives CPU state and memory, and returns a value to place in RAX.
pub type ApiHandlerFn = fn(&mut CpuState, &mut VirtualMemory, &ApiContext) -> u64;

/// Describes the type of a parameter for display purposes
#[derive(Clone, Copy)]
pub enum ParamType {
    /// Pointer to null-terminated ASCII string
    StringA,
    /// Pointer to null-terminated wide (UTF-16) string
    StringW,
    /// Integer displayed as decimal
    Int,
    /// Integer displayed as hex (pointers, handles, flags, etc.)
    Hex,
    /// Pointer to a struct (displayed as hex address)
    Ptr,
    /// Pointer to sockaddr — decoded as IP:port
    SockAddr,
}

/// Describes one parameter
#[derive(Clone)]
pub struct ParamDef {
    pub name: &'static str,
    pub ptype: ParamType,
}

/// Context passed to API handlers with info about the call
pub struct ApiContext {
    #[allow(dead_code)]
    pub dll_name: String,
    #[allow(dead_code)]
    pub func_name: String,
}

/// A logged API call with formatted parameters
#[derive(Clone)]
pub struct ApiCall {
    pub dll_name: String,
    pub func_name: String,
    pub params: String,
}

/// Structured findings collected during emulation
#[derive(Default)]
pub struct Findings {
    /// Network connections: (direction, ip:port)
    pub connections: Vec<(String, String)>,
    /// Processes launched: (api, command_line_or_app_name)
    pub processes: Vec<(String, String)>,
    /// DLLs loaded dynamically at runtime
    pub dlls_loaded: Vec<String>,
    /// Hostnames resolved
    pub dns_lookups: Vec<String>,
    /// URLs accessed (wininet)
    pub urls: Vec<String>,
}

/// What should happen after an API call
pub enum DispatchResult {
    /// Continue emulation
    Continue,
    /// Stop emulation with given reason
    Stop(String),
}

pub struct ApiDispatch {
    /// stub_address -> ApiEntry (from PE export tables)
    pub entries: HashMap<u64, ApiEntry>,
    /// "dll_name!func_name" -> handler function
    handlers: HashMap<String, ApiHandlerFn>,
    /// "dll_name!func_name" -> parameter definitions
    param_defs: HashMap<String, Vec<ParamDef>>,
    /// API names that should stop emulation when called
    stop_on: Vec<String>,
    /// Log of API calls made
    pub call_log: Vec<ApiCall>,
    /// Structured findings
    pub findings: Findings,
}

impl ApiDispatch {
    pub fn new(entries: HashMap<u64, ApiEntry>) -> Self {
        let mut dispatch = Self {
            entries,
            handlers: HashMap::new(),
            param_defs: HashMap::new(),
            stop_on: vec![
                "ExitProcess".to_string(),
                "ExitThread".to_string(),
                "WaitForSingleObject".to_string(),
            ],
            call_log: Vec::new(),
            findings: Findings::default(),
        };
        dispatch.register_default_handlers();
        dispatch.register_param_defs();
        dispatch
    }

    /// Register a handler for "dll!func"
    pub fn register_handler(&mut self, key: &str, handler: ApiHandlerFn) {
        self.handlers.insert(key.to_string(), handler);
    }

    /// Register parameter definitions for "dll!func"
    pub fn register_params(&mut self, key: &str, params: Vec<ParamDef>) {
        self.param_defs.insert(key.to_string(), params);
    }

    fn register_default_handlers(&mut self) {
        self.register_handler("kernel32.dll!LoadLibraryA", handle_load_library_a);
        self.register_handler("kernel32.dll!LoadLibraryW", handle_load_library_w);
        self.register_handler("kernel32.dll!GetProcAddress", handle_get_proc_address);
        self.register_handler("kernel32.dll!VirtualAlloc", handle_virtual_alloc);
        self.register_handler("kernel32.dll!VirtualProtect", handle_virtual_protect);
        self.register_handler("kernel32.dll!ExitProcess", handle_exit_process);
        self.register_handler("kernel32.dll!WaitForSingleObject", handle_wait_for_single_object);
    }

    fn register_param_defs(&mut self) {
        use ParamType::*;

        macro_rules! params {
            ($($name:expr => $ty:ident),+ $(,)?) => {
                vec![$(ParamDef { name: $name, ptype: $ty }),+]
            };
        }

        // kernel32.dll
        self.register_params("kernel32.dll!CloseHandle", params!["hObject" => Hex]);
        self.register_params("kernel32.dll!CreateFileA", params![
            "lpFileName" => StringA, "dwDesiredAccess" => Hex, "dwShareMode" => Hex,
            "lpSecurityAttributes" => Ptr, "dwCreationDisposition" => Hex,
            "dwFlagsAndAttributes" => Hex, "hTemplateFile" => Hex
        ]);
        self.register_params("kernel32.dll!CreateFileW", params![
            "lpFileName" => StringW, "dwDesiredAccess" => Hex, "dwShareMode" => Hex,
            "lpSecurityAttributes" => Ptr, "dwCreationDisposition" => Hex,
            "dwFlagsAndAttributes" => Hex, "hTemplateFile" => Hex
        ]);
        self.register_params("kernel32.dll!CreateProcessA", params![
            "lpApplicationName" => StringA, "lpCommandLine" => StringA,
            "lpProcessAttributes" => Ptr, "lpThreadAttributes" => Ptr,
            "bInheritHandles" => Int, "dwCreationFlags" => Hex,
            "lpEnvironment" => Ptr, "lpCurrentDirectory" => StringA,
            "lpStartupInfo" => Ptr, "lpProcessInformation" => Ptr
        ]);
        self.register_params("kernel32.dll!CreateProcessW", params![
            "lpApplicationName" => StringW, "lpCommandLine" => StringW,
            "lpProcessAttributes" => Ptr, "lpThreadAttributes" => Ptr,
            "bInheritHandles" => Int, "dwCreationFlags" => Hex,
            "lpEnvironment" => Ptr, "lpCurrentDirectory" => StringW,
            "lpStartupInfo" => Ptr, "lpProcessInformation" => Ptr
        ]);
        self.register_params("kernel32.dll!CreateRemoteThread", params![
            "hProcess" => Hex, "lpThreadAttributes" => Ptr, "dwStackSize" => Hex,
            "lpStartAddress" => Hex, "lpParameter" => Hex, "dwCreationFlags" => Hex,
            "lpThreadId" => Ptr
        ]);
        self.register_params("kernel32.dll!CreateThread", params![
            "lpThreadAttributes" => Ptr, "dwStackSize" => Hex,
            "lpStartAddress" => Hex, "lpParameter" => Hex,
            "dwCreationFlags" => Hex, "lpThreadId" => Ptr
        ]);
        self.register_params("kernel32.dll!ExitProcess", params!["uExitCode" => Int]);
        self.register_params("kernel32.dll!ExitThread", params!["dwExitCode" => Int]);
        self.register_params("kernel32.dll!GetCurrentProcess", vec![]);
        self.register_params("kernel32.dll!GetFileSize", params!["hFile" => Hex, "lpFileSizeHigh" => Ptr]);
        self.register_params("kernel32.dll!GetLastError", vec![]);
        self.register_params("kernel32.dll!GetModuleFileNameA", params![
            "hModule" => Hex, "lpFilename" => Ptr, "nSize" => Int
        ]);
        self.register_params("kernel32.dll!GetModuleHandleA", params!["lpModuleName" => StringA]);
        self.register_params("kernel32.dll!GetModuleHandleW", params!["lpModuleName" => StringW]);
        self.register_params("kernel32.dll!GetProcAddress", params!["hModule" => Hex, "lpProcName" => StringA]);
        self.register_params("kernel32.dll!GetSystemDirectoryA", params!["lpBuffer" => Ptr, "uSize" => Int]);
        self.register_params("kernel32.dll!GetTempPathA", params!["nBufferLength" => Int, "lpBuffer" => Ptr]);
        self.register_params("kernel32.dll!GlobalAlloc", params!["uFlags" => Hex, "dwBytes" => Hex]);
        self.register_params("kernel32.dll!GlobalFree", params!["hMem" => Hex]);
        self.register_params("kernel32.dll!HeapAlloc", params!["hHeap" => Hex, "dwFlags" => Hex, "dwBytes" => Hex]);
        self.register_params("kernel32.dll!HeapCreate", params!["flOptions" => Hex, "dwInitialSize" => Hex, "dwMaximumSize" => Hex]);
        self.register_params("kernel32.dll!HeapFree", params!["hHeap" => Hex, "dwFlags" => Hex, "lpMem" => Hex]);
        self.register_params("kernel32.dll!LoadLibraryA", params!["lpLibFileName" => StringA]);
        self.register_params("kernel32.dll!LoadLibraryW", params!["lpLibFileName" => StringW]);
        self.register_params("kernel32.dll!LoadLibraryExA", params![
            "lpLibFileName" => StringA, "hFile" => Hex, "dwFlags" => Hex
        ]);
        self.register_params("kernel32.dll!LoadLibraryExW", params![
            "lpLibFileName" => StringW, "hFile" => Hex, "dwFlags" => Hex
        ]);
        self.register_params("kernel32.dll!LocalAlloc", params!["uFlags" => Hex, "uBytes" => Hex]);
        self.register_params("kernel32.dll!LocalFree", params!["hMem" => Hex]);
        self.register_params("kernel32.dll!OpenProcess", params![
            "dwDesiredAccess" => Hex, "bInheritHandle" => Int, "dwProcessId" => Int
        ]);
        self.register_params("kernel32.dll!ReadFile", params![
            "hFile" => Hex, "lpBuffer" => Ptr, "nNumberOfBytesToRead" => Hex,
            "lpNumberOfBytesRead" => Ptr, "lpOverlapped" => Ptr
        ]);
        self.register_params("kernel32.dll!ReadProcessMemory", params![
            "hProcess" => Hex, "lpBaseAddress" => Hex, "lpBuffer" => Ptr,
            "nSize" => Hex, "lpNumberOfBytesRead" => Ptr
        ]);
        self.register_params("kernel32.dll!SetFilePointer", params![
            "hFile" => Hex, "lDistanceToMove" => Int,
            "lpDistanceToMoveHigh" => Ptr, "dwMoveMethod" => Int
        ]);
        self.register_params("kernel32.dll!Sleep", params!["dwMilliseconds" => Int]);
        self.register_params("kernel32.dll!VirtualAlloc", params![
            "lpAddress" => Hex, "dwSize" => Hex, "flAllocationType" => Hex, "flProtect" => Hex
        ]);
        self.register_params("kernel32.dll!VirtualAllocEx", params![
            "hProcess" => Hex, "lpAddress" => Hex, "dwSize" => Hex,
            "flAllocationType" => Hex, "flProtect" => Hex
        ]);
        self.register_params("kernel32.dll!VirtualFree", params![
            "lpAddress" => Hex, "dwSize" => Hex, "dwFreeType" => Hex
        ]);
        self.register_params("kernel32.dll!VirtualProtect", params![
            "lpAddress" => Hex, "dwSize" => Hex, "flNewProtect" => Hex, "lpflOldProtect" => Ptr
        ]);
        self.register_params("kernel32.dll!VirtualProtectEx", params![
            "hProcess" => Hex, "lpAddress" => Hex, "dwSize" => Hex,
            "flNewProtect" => Hex, "lpflOldProtect" => Ptr
        ]);
        self.register_params("kernel32.dll!WaitForSingleObject", params![
            "hHandle" => Hex, "dwMilliseconds" => Int
        ]);
        self.register_params("kernel32.dll!WinExec", params!["lpCmdLine" => StringA, "uCmdShow" => Int]);
        self.register_params("kernel32.dll!WriteFile", params![
            "hFile" => Hex, "lpBuffer" => Ptr, "nNumberOfBytesToWrite" => Hex,
            "lpNumberOfBytesWritten" => Ptr, "lpOverlapped" => Ptr
        ]);
        self.register_params("kernel32.dll!WriteProcessMemory", params![
            "hProcess" => Hex, "lpBaseAddress" => Hex, "lpBuffer" => Ptr,
            "nSize" => Hex, "lpNumberOfBytesWritten" => Ptr
        ]);
        self.register_params("kernel32.dll!lstrlenA", params!["lpString" => StringA]);
        self.register_params("kernel32.dll!lstrcmpA", params!["lpString1" => StringA, "lpString2" => StringA]);
        self.register_params("kernel32.dll!lstrcmpiA", params!["lpString1" => StringA, "lpString2" => StringA]);

        // ntdll.dll
        self.register_params("ntdll.dll!NtAllocateVirtualMemory", params![
            "ProcessHandle" => Hex, "BaseAddress" => Ptr, "ZeroBits" => Hex,
            "RegionSize" => Ptr, "AllocationType" => Hex, "Protect" => Hex
        ]);
        self.register_params("ntdll.dll!NtClose", params!["Handle" => Hex]);
        self.register_params("ntdll.dll!NtCreateFile", params![
            "FileHandle" => Ptr, "DesiredAccess" => Hex, "ObjectAttributes" => Ptr,
            "IoStatusBlock" => Ptr, "AllocationSize" => Ptr, "FileAttributes" => Hex,
            "ShareAccess" => Hex, "CreateDisposition" => Hex, "CreateOptions" => Hex, "EaBuffer" => Ptr
        ]);
        self.register_params("ntdll.dll!NtCreateSection", params![
            "SectionHandle" => Ptr, "DesiredAccess" => Hex, "ObjectAttributes" => Ptr,
            "MaximumSize" => Ptr, "SectionPageProtection" => Hex, "AllocationAttributes" => Hex, "FileHandle" => Hex
        ]);
        self.register_params("ntdll.dll!NtCreateThreadEx", params![
            "ThreadHandle" => Ptr, "DesiredAccess" => Hex, "ObjectAttributes" => Ptr,
            "ProcessHandle" => Hex, "StartRoutine" => Hex, "Argument" => Hex
        ]);
        self.register_params("ntdll.dll!NtMapViewOfSection", params![
            "SectionHandle" => Hex, "ProcessHandle" => Hex, "BaseAddress" => Ptr,
            "ZeroBits" => Hex, "CommitSize" => Hex, "SectionOffset" => Ptr,
            "ViewSize" => Ptr, "InheritDisposition" => Int, "AllocationType" => Hex, "Win32Protect" => Hex
        ]);
        self.register_params("ntdll.dll!NtOpenProcess", params![
            "ProcessHandle" => Ptr, "DesiredAccess" => Hex,
            "ObjectAttributes" => Ptr, "ClientId" => Ptr
        ]);
        self.register_params("ntdll.dll!NtProtectVirtualMemory", params![
            "ProcessHandle" => Hex, "BaseAddress" => Ptr, "RegionSize" => Ptr,
            "NewProtect" => Hex, "OldProtect" => Ptr
        ]);
        self.register_params("ntdll.dll!NtQueryInformationProcess", params![
            "ProcessHandle" => Hex, "ProcessInformationClass" => Int,
            "ProcessInformation" => Ptr, "ProcessInformationLength" => Int, "ReturnLength" => Ptr
        ]);
        self.register_params("ntdll.dll!NtReadVirtualMemory", params![
            "ProcessHandle" => Hex, "BaseAddress" => Hex, "Buffer" => Ptr,
            "BufferSize" => Hex, "NumberOfBytesRead" => Ptr
        ]);
        self.register_params("ntdll.dll!NtUnmapViewOfSection", params![
            "ProcessHandle" => Hex, "BaseAddress" => Hex
        ]);
        self.register_params("ntdll.dll!NtWriteVirtualMemory", params![
            "ProcessHandle" => Hex, "BaseAddress" => Hex, "Buffer" => Ptr,
            "BufferSize" => Hex, "NumberOfBytesWritten" => Ptr
        ]);
        self.register_params("ntdll.dll!RtlAllocateHeap", params![
            "HeapHandle" => Hex, "Flags" => Hex, "Size" => Hex
        ]);
        self.register_params("ntdll.dll!RtlCreateHeap", params![
            "Flags" => Hex, "HeapBase" => Hex, "ReserveSize" => Hex,
            "CommitSize" => Hex, "Lock" => Ptr, "Parameters" => Ptr
        ]);
        self.register_params("ntdll.dll!RtlDecompressBuffer", params![
            "CompressionFormat" => Hex, "UncompressedBuffer" => Ptr,
            "UncompressedBufferSize" => Hex, "CompressedBuffer" => Ptr,
            "CompressedBufferSize" => Hex, "FinalUncompressedSize" => Ptr
        ]);
        self.register_params("ntdll.dll!RtlFreeHeap", params![
            "HeapHandle" => Hex, "Flags" => Hex, "BaseAddress" => Hex
        ]);
        self.register_params("ntdll.dll!RtlGetVersion", params!["lpVersionInformation" => Ptr]);
        self.register_params("ntdll.dll!RtlInitUnicodeString", params![
            "DestinationString" => Ptr, "SourceString" => StringW
        ]);
        self.register_params("ntdll.dll!RtlMoveMemory", params![
            "Destination" => Hex, "Source" => Hex, "Length" => Hex
        ]);
        self.register_params("ntdll.dll!RtlZeroMemory", params!["Destination" => Hex, "Length" => Hex]);

        // user32.dll
        self.register_params("user32.dll!MessageBoxA", params![
            "hWnd" => Hex, "lpText" => StringA, "lpCaption" => StringA, "uType" => Hex
        ]);
        self.register_params("user32.dll!MessageBoxW", params![
            "hWnd" => Hex, "lpText" => StringW, "lpCaption" => StringW, "uType" => Hex
        ]);
        self.register_params("user32.dll!MessageBoxExA", params![
            "hWnd" => Hex, "lpText" => StringA, "lpCaption" => StringA, "uType" => Hex, "wLanguageId" => Hex
        ]);
        self.register_params("user32.dll!MessageBoxExW", params![
            "hWnd" => Hex, "lpText" => StringW, "lpCaption" => StringW, "uType" => Hex, "wLanguageId" => Hex
        ]);
        self.register_params("user32.dll!FindWindowA", params!["lpClassName" => StringA, "lpWindowName" => StringA]);
        self.register_params("user32.dll!FindWindowW", params!["lpClassName" => StringW, "lpWindowName" => StringW]);
        self.register_params("user32.dll!ShowWindow", params!["hWnd" => Hex, "nCmdShow" => Int]);
        self.register_params("user32.dll!PostMessageA", params!["hWnd" => Hex, "Msg" => Hex, "wParam" => Hex, "lParam" => Hex]);
        self.register_params("user32.dll!PostMessageW", params!["hWnd" => Hex, "Msg" => Hex, "wParam" => Hex, "lParam" => Hex]);
        self.register_params("user32.dll!SendMessageA", params!["hWnd" => Hex, "Msg" => Hex, "wParam" => Hex, "lParam" => Hex]);
        self.register_params("user32.dll!SendMessageW", params!["hWnd" => Hex, "Msg" => Hex, "wParam" => Hex, "lParam" => Hex]);
        self.register_params("user32.dll!CreateWindowExA", params![
            "dwExStyle" => Hex, "lpClassName" => StringA, "lpWindowName" => StringA, "dwStyle" => Hex
        ]);
        self.register_params("user32.dll!CreateWindowExW", params![
            "dwExStyle" => Hex, "lpClassName" => StringW, "lpWindowName" => StringW, "dwStyle" => Hex
        ]);
        self.register_params("user32.dll!GetWindowTextA", params!["hWnd" => Hex, "lpString" => Ptr, "nMaxCount" => Int]);
        self.register_params("user32.dll!GetWindowTextW", params!["hWnd" => Hex, "lpString" => Ptr, "nMaxCount" => Int]);
        self.register_params("user32.dll!SetWindowTextA", params!["hWnd" => Hex, "lpString" => StringA]);
        self.register_params("user32.dll!SetWindowTextW", params!["hWnd" => Hex, "lpString" => StringW]);
        self.register_params("user32.dll!PostQuitMessage", params!["nExitCode" => Int]);
        self.register_params("user32.dll!GetDesktopWindow", vec![]);
        self.register_params("user32.dll!GetForegroundWindow", vec![]);
        self.register_params("user32.dll!GetSystemMetrics", params!["nIndex" => Int]);
        self.register_params("user32.dll!GetKeyState", params!["nVirtKey" => Int]);
        self.register_params("user32.dll!wsprintfA", params!["lpOut" => Ptr, "lpFmt" => StringA]);
        self.register_params("user32.dll!wsprintfW", params!["lpOut" => Ptr, "lpFmt" => StringW]);

        // wininet.dll
        self.register_params("wininet.dll!InternetOpenA", params![
            "lpszAgent" => StringA, "dwAccessType" => Hex, "lpszProxy" => StringA, "lpszProxyBypass" => StringA
        ]);
        self.register_params("wininet.dll!InternetOpenW", params![
            "lpszAgent" => StringW, "dwAccessType" => Hex, "lpszProxy" => StringW, "lpszProxyBypass" => StringW
        ]);
        self.register_params("wininet.dll!InternetConnectA", params![
            "hInternet" => Hex, "lpszServerName" => StringA, "nServerPort" => Int, "lpszUserName" => StringA
        ]);
        self.register_params("wininet.dll!InternetConnectW", params![
            "hInternet" => Hex, "lpszServerName" => StringW, "nServerPort" => Int, "lpszUserName" => StringW
        ]);
        self.register_params("wininet.dll!HttpOpenRequestA", params![
            "hConnect" => Hex, "lpszVerb" => StringA, "lpszObjectName" => StringA, "lpszVersion" => StringA
        ]);
        self.register_params("wininet.dll!HttpOpenRequestW", params![
            "hConnect" => Hex, "lpszVerb" => StringW, "lpszObjectName" => StringW, "lpszVersion" => StringW
        ]);
        self.register_params("wininet.dll!HttpSendRequestA", params![
            "hRequest" => Hex, "lpszHeaders" => StringA, "dwHeadersLength" => Int, "lpOptional" => Ptr
        ]);
        self.register_params("wininet.dll!HttpSendRequestW", params![
            "hRequest" => Hex, "lpszHeaders" => StringW, "dwHeadersLength" => Int, "lpOptional" => Ptr
        ]);
        self.register_params("wininet.dll!HttpSendRequestExA", params![
            "hRequest" => Hex, "lpBuffersIn" => Ptr, "lpBuffersOut" => Ptr, "dwFlags" => Hex
        ]);
        self.register_params("wininet.dll!HttpSendRequestExW", params![
            "hRequest" => Hex, "lpBuffersIn" => Ptr, "lpBuffersOut" => Ptr, "dwFlags" => Hex
        ]);
        self.register_params("wininet.dll!HttpEndRequestA", params![
            "hRequest" => Hex, "lpBuffersOut" => Ptr, "dwFlags" => Hex, "dwContext" => Hex
        ]);
        self.register_params("wininet.dll!HttpAddRequestHeadersA", params![
            "hRequest" => Hex, "lpszHeaders" => StringA, "dwHeadersLength" => Int, "dwModifiers" => Hex
        ]);
        self.register_params("wininet.dll!HttpAddRequestHeadersW", params![
            "hRequest" => Hex, "lpszHeaders" => StringW, "dwHeadersLength" => Int, "dwModifiers" => Hex
        ]);
        self.register_params("wininet.dll!HttpQueryInfoA", params![
            "hRequest" => Hex, "dwInfoLevel" => Hex, "lpBuffer" => Ptr, "lpdwBufferLength" => Ptr
        ]);
        self.register_params("wininet.dll!HttpQueryInfoW", params![
            "hRequest" => Hex, "dwInfoLevel" => Hex, "lpBuffer" => Ptr, "lpdwBufferLength" => Ptr
        ]);
        self.register_params("wininet.dll!InternetOpenUrlA", params![
            "hInternet" => Hex, "lpszUrl" => StringA, "lpszHeaders" => StringA, "dwHeadersLength" => Int
        ]);
        self.register_params("wininet.dll!InternetOpenUrlW", params![
            "hInternet" => Hex, "lpszUrl" => StringW, "lpszHeaders" => StringW, "dwHeadersLength" => Int
        ]);
        self.register_params("wininet.dll!InternetReadFile", params![
            "hFile" => Hex, "lpBuffer" => Ptr, "dwNumberOfBytesToRead" => Int, "lpdwNumberOfBytesRead" => Ptr
        ]);
        self.register_params("wininet.dll!InternetReadFileExA", params![
            "hFile" => Hex, "lpBuffersOut" => Ptr, "dwFlags" => Hex, "dwContext" => Hex
        ]);
        self.register_params("wininet.dll!InternetWriteFile", params![
            "hFile" => Hex, "lpBuffer" => Ptr, "dwNumberOfBytesToWrite" => Int, "lpdwNumberOfBytesWritten" => Ptr
        ]);
        self.register_params("wininet.dll!InternetCloseHandle", params!["hInternet" => Hex]);
        self.register_params("wininet.dll!InternetQueryDataAvailable", params![
            "hFile" => Hex, "lpdwNumberOfBytesAvailable" => Ptr, "dwFlags" => Hex, "dwContext" => Hex
        ]);
        self.register_params("wininet.dll!InternetSetOptionA", params![
            "hInternet" => Hex, "dwOption" => Hex, "lpBuffer" => Ptr, "dwBufferLength" => Int
        ]);
        self.register_params("wininet.dll!InternetSetOptionW", params![
            "hInternet" => Hex, "dwOption" => Hex, "lpBuffer" => Ptr, "dwBufferLength" => Int
        ]);
        self.register_params("wininet.dll!InternetQueryOptionA", params![
            "hInternet" => Hex, "dwOption" => Hex, "lpBuffer" => Ptr, "lpdwBufferLength" => Ptr
        ]);
        self.register_params("wininet.dll!InternetQueryOptionW", params![
            "hInternet" => Hex, "dwOption" => Hex, "lpBuffer" => Ptr, "lpdwBufferLength" => Ptr
        ]);
        self.register_params("wininet.dll!InternetGetConnectedState", params![
            "lpdwFlags" => Ptr, "dwReserved" => Hex
        ]);
        self.register_params("wininet.dll!InternetCrackUrlA", params![
            "lpszUrl" => StringA, "dwUrlLength" => Int, "dwFlags" => Hex, "lpUrlComponents" => Ptr
        ]);
        self.register_params("wininet.dll!InternetCrackUrlW", params![
            "lpszUrl" => StringW, "dwUrlLength" => Int, "dwFlags" => Hex, "lpUrlComponents" => Ptr
        ]);
        self.register_params("wininet.dll!InternetSetStatusCallbackA", params![
            "hInternet" => Hex, "lpfnInternetCallback" => Ptr
        ]);
        self.register_params("wininet.dll!InternetAttemptConnect", params!["dwReserved" => Hex]);
        self.register_params("wininet.dll!FtpOpenFileA", params![
            "hConnect" => Hex, "lpszFileName" => StringA, "dwAccess" => Hex, "dwFlags" => Hex
        ]);
        self.register_params("wininet.dll!FtpGetFileA", params![
            "hConnect" => Hex, "lpszRemoteFile" => StringA, "lpszNewFile" => StringA, "fFailIfExists" => Int
        ]);
        self.register_params("wininet.dll!FtpPutFileA", params![
            "hConnect" => Hex, "lpszLocalFile" => StringA, "lpszNewRemoteFile" => StringA, "dwFlags" => Hex
        ]);
        self.register_params("wininet.dll!FtpDeleteFileA", params!["hConnect" => Hex, "lpszFileName" => StringA]);
        self.register_params("wininet.dll!FtpRenameFileA", params![
            "hConnect" => Hex, "lpszExisting" => StringA, "lpszNew" => StringA
        ]);
        self.register_params("wininet.dll!FtpCreateDirectoryA", params!["hConnect" => Hex, "lpszDirectory" => StringA]);
        self.register_params("wininet.dll!FtpRemoveDirectoryA", params!["hConnect" => Hex, "lpszDirectory" => StringA]);
        self.register_params("wininet.dll!FtpSetCurrentDirectoryA", params!["hConnect" => Hex, "lpszDirectory" => StringA]);
        self.register_params("wininet.dll!FtpGetCurrentDirectoryA", params![
            "hConnect" => Hex, "lpszCurrentDirectory" => Ptr, "lpdwCurrentDirectory" => Ptr
        ]);
        self.register_params("wininet.dll!FtpCommandA", params![
            "hConnect" => Hex, "fExpectResponse" => Int, "dwFlags" => Hex, "lpszCommand" => StringA
        ]);
        self.register_params("wininet.dll!FtpFindFirstFileA", params![
            "hConnect" => Hex, "lpszSearchFile" => StringA, "lpFindFileData" => Ptr, "dwFlags" => Hex
        ]);
        self.register_params("wininet.dll!FtpGetFileSize", params!["hFile" => Hex, "lpdwFileSizeHigh" => Ptr]);

        // ws2_32.dll
        self.register_params("ws2_32.dll!WSAStartup", params!["wVersionRequired" => Hex, "lpWSAData" => Ptr]);
        self.register_params("ws2_32.dll!WSACleanup", vec![]);
        self.register_params("ws2_32.dll!WSAGetLastError", vec![]);
        self.register_params("ws2_32.dll!WSASetLastError", params!["iError" => Int]);
        self.register_params("ws2_32.dll!WSASocketA", params![
            "af" => Int, "type" => Int, "protocol" => Int,
            "lpProtocolInfo" => Ptr, "g" => Int, "dwFlags" => Hex
        ]);
        self.register_params("ws2_32.dll!WSASocketW", params![
            "af" => Int, "type" => Int, "protocol" => Int,
            "lpProtocolInfo" => Ptr, "g" => Int, "dwFlags" => Hex
        ]);
        self.register_params("ws2_32.dll!WSAConnect", params![
            "s" => Hex, "name" => SockAddr, "namelen" => Int,
            "lpCallerData" => Ptr, "lpCalleeData" => Ptr,
            "lpSQOS" => Ptr, "lpGQOS" => Ptr
        ]);
        self.register_params("ws2_32.dll!WSAAccept", params![
            "s" => Hex, "addr" => Ptr, "addrlen" => Ptr,
            "lpfnCondition" => Hex, "dwCallbackData" => Hex
        ]);
        self.register_params("ws2_32.dll!WSASend", params![
            "s" => Hex, "lpBuffers" => Ptr, "dwBufferCount" => Int,
            "lpNumberOfBytesSent" => Ptr, "dwFlags" => Hex, "lpOverlapped" => Ptr
        ]);
        self.register_params("ws2_32.dll!WSARecv", params![
            "s" => Hex, "lpBuffers" => Ptr, "dwBufferCount" => Int,
            "lpNumberOfBytesRecvd" => Ptr, "lpFlags" => Ptr, "lpOverlapped" => Ptr
        ]);
        self.register_params("ws2_32.dll!WSASendTo", params![
            "s" => Hex, "lpBuffers" => Ptr, "dwBufferCount" => Int,
            "lpNumberOfBytesSent" => Ptr, "dwFlags" => Hex, "lpTo" => SockAddr
        ]);
        self.register_params("ws2_32.dll!WSARecvFrom", params![
            "s" => Hex, "lpBuffers" => Ptr, "dwBufferCount" => Int,
            "lpNumberOfBytesRecvd" => Ptr, "lpFlags" => Ptr, "lpFrom" => SockAddr
        ]);
        self.register_params("ws2_32.dll!WSAIoctl", params![
            "s" => Hex, "dwIoControlCode" => Hex, "lpvInBuffer" => Ptr,
            "cbInBuffer" => Hex, "lpvOutBuffer" => Ptr, "cbOutBuffer" => Hex
        ]);
        self.register_params("ws2_32.dll!WSADuplicateSocketA", params![
            "s" => Hex, "dwProcessId" => Int, "lpProtocolInfo" => Ptr
        ]);
        self.register_params("ws2_32.dll!WSAGetOverlappedResult", params![
            "s" => Hex, "lpOverlapped" => Ptr, "lpcbTransfer" => Ptr,
            "fWait" => Int, "lpdwFlags" => Ptr
        ]);
        self.register_params("ws2_32.dll!WSAStringToAddressA", params![
            "AddressString" => StringA, "AddressFamily" => Int,
            "lpProtocolInfo" => Ptr, "lpAddress" => Ptr, "lpAddressLength" => Ptr
        ]);
        self.register_params("ws2_32.dll!WSAWaitForMultipleEvents", params![
            "cEvents" => Int, "lphEvents" => Ptr, "fWaitAll" => Int,
            "dwTimeout" => Int, "fAlertable" => Int
        ]);
        self.register_params("ws2_32.dll!socket", params!["af" => Int, "type" => Int, "protocol" => Int]);
        self.register_params("ws2_32.dll!bind", params!["s" => Hex, "name" => SockAddr, "namelen" => Int]);
        self.register_params("ws2_32.dll!listen", params!["s" => Hex, "backlog" => Int]);
        self.register_params("ws2_32.dll!accept", params!["s" => Hex, "addr" => Ptr, "addrlen" => Ptr]);
        self.register_params("ws2_32.dll!connect", params!["s" => Hex, "name" => SockAddr, "namelen" => Int]);
        self.register_params("ws2_32.dll!send", params![
            "s" => Hex, "buf" => Ptr, "len" => Int, "flags" => Hex
        ]);
        self.register_params("ws2_32.dll!recv", params![
            "s" => Hex, "buf" => Ptr, "len" => Int, "flags" => Hex
        ]);
        self.register_params("ws2_32.dll!sendto", params![
            "s" => Hex, "buf" => Ptr, "len" => Int, "flags" => Hex,
            "to" => SockAddr, "tolen" => Int
        ]);
        self.register_params("ws2_32.dll!recvfrom", params![
            "s" => Hex, "buf" => Ptr, "len" => Int, "flags" => Hex,
            "from" => Ptr, "fromlen" => Ptr
        ]);
        self.register_params("ws2_32.dll!closesocket", params!["s" => Hex]);
        self.register_params("ws2_32.dll!shutdown", params!["s" => Hex, "how" => Int]);
        self.register_params("ws2_32.dll!select", params![
            "nfds" => Int, "readfds" => Ptr, "writefds" => Ptr,
            "exceptfds" => Ptr, "timeout" => Ptr
        ]);
        self.register_params("ws2_32.dll!setsockopt", params![
            "s" => Hex, "level" => Int, "optname" => Int,
            "optval" => Ptr, "optlen" => Int
        ]);
        self.register_params("ws2_32.dll!getsockopt", params![
            "s" => Hex, "level" => Int, "optname" => Int,
            "optval" => Ptr, "optlen" => Ptr
        ]);
        self.register_params("ws2_32.dll!ioctlsocket", params!["s" => Hex, "cmd" => Hex, "argp" => Ptr]);
        self.register_params("ws2_32.dll!gethostbyname", params!["name" => StringA]);
        self.register_params("ws2_32.dll!gethostname", params!["name" => Ptr, "namelen" => Int]);
        self.register_params("ws2_32.dll!getaddrinfo", params![
            "pNodeName" => StringA, "pServiceName" => StringA,
            "pHints" => Ptr, "ppResult" => Ptr
        ]);
        self.register_params("ws2_32.dll!freeaddrinfo", params!["pAddrInfo" => Ptr]);
        self.register_params("ws2_32.dll!getpeername", params!["s" => Hex, "name" => Ptr, "namelen" => Ptr]);
        self.register_params("ws2_32.dll!getsockname", params!["s" => Hex, "name" => Ptr, "namelen" => Ptr]);
        self.register_params("ws2_32.dll!inet_addr", params!["cp" => StringA]);
        self.register_params("ws2_32.dll!inet_ntoa", params!["in" => Hex]);
        self.register_params("ws2_32.dll!htonl", params!["hostlong" => Int]);
        self.register_params("ws2_32.dll!htons", params!["hostshort" => Int]);
        self.register_params("ws2_32.dll!ntohl", params!["netlong" => Int]);
        self.register_params("ws2_32.dll!ntohs", params!["netshort" => Int]);
    }

    /// Read the raw argument value at position `idx` (0-based) per x64 calling convention.
    fn read_arg(cpu: &CpuState, mem: &mut VirtualMemory, idx: usize) -> u64 {
        match idx {
            0 => cpu.get_reg64(Register::RCX),
            1 => cpu.get_reg64(Register::RDX),
            2 => cpu.get_reg64(Register::R8),
            3 => cpu.get_reg64(Register::R9),
            _ => {
                let rsp = cpu.get_reg64(Register::RSP);
                mem.read_u64(rsp + 0x28 + ((idx - 4) as u64) * 8)
            }
        }
    }

    /// Format a single parameter value according to its type (plain, no color)
    fn format_param_plain(val: u64, ptype: ParamType, mem: &mut VirtualMemory) -> String {
        match ptype {
            ParamType::StringA => {
                if val < 0x1000 {
                    if val == 0 { "NULL".to_string() } else { format!("0x{:X}", val) }
                } else {
                    format!("\"{}\"", mem.read_string(val))
                }
            }
            ParamType::StringW => {
                if val < 0x1000 {
                    if val == 0 { "NULL".to_string() } else { format!("0x{:X}", val) }
                } else {
                    format!("L\"{}\"", mem.read_wide_string(val))
                }
            }
            ParamType::Int => format!("{}", val as i64),
            ParamType::Hex => format!("0x{:X}", val),
            ParamType::Ptr => {
                if val == 0 { "NULL".to_string() } else { format!("0x{:X}", val) }
            }
            ParamType::SockAddr => format_sockaddr(val, mem),
        }
    }

    /// Format a single parameter value with ANSI colors
    fn format_param_color(val: u64, ptype: ParamType, mem: &mut VirtualMemory) -> String {
        use crate::colors::*;
        match ptype {
            ParamType::StringA => {
                if val < 0x1000 {
                    if val == 0 { format!("{DIM}NULL{RESET}") } else { format!("{DIM}0x{:X}{RESET}", val) }
                } else {
                    format!("{GREEN}\"{}\"{RESET}", mem.read_string(val))
                }
            }
            ParamType::StringW => {
                if val < 0x1000 {
                    if val == 0 { format!("{DIM}NULL{RESET}") } else { format!("{DIM}0x{:X}{RESET}", val) }
                } else {
                    format!("{GREEN}L\"{}\"{RESET}", mem.read_wide_string(val))
                }
            }
            ParamType::Int => format!("{BWHITE}{}{RESET}", val as i64),
            ParamType::Hex => format!("{CYAN}0x{:X}{RESET}", val),
            ParamType::Ptr => {
                if val == 0 { format!("{DIM}NULL{RESET}") } else { format!("{DIM}0x{:X}{RESET}", val) }
            }
            ParamType::SockAddr => {
                let s = format_sockaddr(val, mem);
                if s == "NULL" { format!("{DIM}NULL{RESET}") }
                else { format!("{BRED}{}{RESET}", s) }
            }
        }
    }

    /// Format all parameters — plain version for the call log
    fn format_params_plain(cpu: &CpuState, mem: &mut VirtualMemory, defs: &[ParamDef]) -> String {
        if defs.is_empty() {
            return String::new();
        }
        let parts: Vec<String> = defs.iter().enumerate().map(|(i, def)| {
            let val = Self::read_arg(cpu, mem, i);
            format!("{}={}", def.name, Self::format_param_plain(val, def.ptype, mem))
        }).collect();
        parts.join(", ")
    }

    /// Format all parameters — colored version for live console output
    fn format_params_color(cpu: &CpuState, mem: &mut VirtualMemory, defs: &[ParamDef]) -> String {
        use crate::colors::*;
        if defs.is_empty() {
            return String::new();
        }
        let parts: Vec<String> = defs.iter().enumerate().map(|(i, def)| {
            let val = Self::read_arg(cpu, mem, i);
            format!("{DIM}{}{RESET}={}", def.name, Self::format_param_color(val, def.ptype, mem))
        }).collect();
        parts.join(", ")
    }

    /// Extract findings from an API call (connections, processes, DNS, DLLs)
    fn collect_findings(&mut self, func_name: &str, cpu: &CpuState, mem: &mut VirtualMemory) {
        match func_name {
            // Network connections
            "connect" | "WSAConnect" => {
                let sockaddr_ptr = Self::read_arg(cpu, mem, 1);
                if sockaddr_ptr >= 0x1000 {
                    let addr = format_sockaddr(sockaddr_ptr, mem);
                    if addr != "NULL" {
                        self.findings.connections.push(("connect".to_string(), addr));
                    }
                }
            }
            "bind" => {
                let sockaddr_ptr = Self::read_arg(cpu, mem, 1);
                if sockaddr_ptr >= 0x1000 {
                    let addr = format_sockaddr(sockaddr_ptr, mem);
                    if addr != "NULL" {
                        self.findings.connections.push(("bind".to_string(), addr));
                    }
                }
            }
            "sendto" => {
                let sockaddr_ptr = Self::read_arg(cpu, mem, 4);
                if sockaddr_ptr >= 0x1000 {
                    let addr = format_sockaddr(sockaddr_ptr, mem);
                    if addr != "NULL" {
                        self.findings.connections.push(("sendto".to_string(), addr));
                    }
                }
            }
            "WSASendTo" => {
                let sockaddr_ptr = Self::read_arg(cpu, mem, 5);
                if sockaddr_ptr >= 0x1000 {
                    let addr = format_sockaddr(sockaddr_ptr, mem);
                    if addr != "NULL" {
                        self.findings.connections.push(("WSASendTo".to_string(), addr));
                    }
                }
            }

            // DNS lookups
            "gethostbyname" => {
                let name_ptr = Self::read_arg(cpu, mem, 0);
                if name_ptr >= 0x1000 {
                    let name = mem.read_string(name_ptr);
                    if !name.is_empty() {
                        self.findings.dns_lookups.push(name);
                    }
                }
            }
            "getaddrinfo" => {
                let node_ptr = Self::read_arg(cpu, mem, 0);
                if node_ptr >= 0x1000 {
                    let name = mem.read_string(node_ptr);
                    if !name.is_empty() {
                        self.findings.dns_lookups.push(name);
                    }
                }
            }

            // Process creation
            "CreateProcessA" => {
                let app_ptr = Self::read_arg(cpu, mem, 0);
                let cmd_ptr = Self::read_arg(cpu, mem, 1);
                let desc = if cmd_ptr >= 0x1000 {
                    mem.read_string(cmd_ptr)
                } else if app_ptr >= 0x1000 {
                    mem.read_string(app_ptr)
                } else {
                    String::new()
                };
                if !desc.is_empty() {
                    self.findings.processes.push(("CreateProcessA".to_string(), desc));
                }
            }
            "CreateProcessW" => {
                let app_ptr = Self::read_arg(cpu, mem, 0);
                let cmd_ptr = Self::read_arg(cpu, mem, 1);
                let desc = if cmd_ptr >= 0x1000 {
                    mem.read_wide_string(cmd_ptr)
                } else if app_ptr >= 0x1000 {
                    mem.read_wide_string(app_ptr)
                } else {
                    String::new()
                };
                if !desc.is_empty() {
                    self.findings.processes.push(("CreateProcessW".to_string(), desc));
                }
            }
            "WinExec" => {
                let cmd_ptr = Self::read_arg(cpu, mem, 0);
                if cmd_ptr >= 0x1000 {
                    let cmd = mem.read_string(cmd_ptr);
                    if !cmd.is_empty() {
                        self.findings.processes.push(("WinExec".to_string(), cmd));
                    }
                }
            }

            // WinINet connections
            "InternetConnectA" => {
                let server_ptr = Self::read_arg(cpu, mem, 1);
                let port = Self::read_arg(cpu, mem, 2) as u16;
                if server_ptr >= 0x1000 {
                    let server = mem.read_string(server_ptr);
                    if !server.is_empty() {
                        let addr = if port != 0 {
                            format!("{}:{}", server, port)
                        } else {
                            server
                        };
                        self.findings.connections.push(("InternetConnectA".to_string(), addr));
                    }
                }
            }
            "InternetConnectW" => {
                let server_ptr = Self::read_arg(cpu, mem, 1);
                let port = Self::read_arg(cpu, mem, 2) as u16;
                if server_ptr >= 0x1000 {
                    let server = mem.read_wide_string(server_ptr);
                    if !server.is_empty() {
                        let addr = if port != 0 {
                            format!("{}:{}", server, port)
                        } else {
                            server
                        };
                        self.findings.connections.push(("InternetConnectW".to_string(), addr));
                    }
                }
            }
            "InternetOpenUrlA" => {
                let url_ptr = Self::read_arg(cpu, mem, 1);
                if url_ptr >= 0x1000 {
                    let url = mem.read_string(url_ptr);
                    if !url.is_empty() {
                        self.findings.urls.push(url);
                    }
                }
            }
            "InternetOpenUrlW" => {
                let url_ptr = Self::read_arg(cpu, mem, 1);
                if url_ptr >= 0x1000 {
                    let url = mem.read_wide_string(url_ptr);
                    if !url.is_empty() {
                        self.findings.urls.push(url);
                    }
                }
            }

            // DLL loading
            "LoadLibraryA" | "LoadLibraryExA" => {
                let name_ptr = Self::read_arg(cpu, mem, 0);
                if name_ptr >= 0x1000 {
                    let name = mem.read_string(name_ptr);
                    if !name.is_empty() {
                        self.findings.dlls_loaded.push(name);
                    }
                }
            }
            "LoadLibraryW" | "LoadLibraryExW" => {
                let name_ptr = Self::read_arg(cpu, mem, 0);
                if name_ptr >= 0x1000 {
                    let name = mem.read_wide_string(name_ptr);
                    if !name.is_empty() {
                        self.findings.dlls_loaded.push(name);
                    }
                }
            }

            _ => {}
        }
    }

    /// Check if `addr` is an API stub. If so, handle it and return the dispatch result.
    pub fn try_dispatch(&mut self, addr: u64, cpu: &mut CpuState, mem: &mut VirtualMemory) -> Option<DispatchResult> {
        use crate::colors::*;
        let entry = self.entries.get(&addr)?.clone();

        let key = format!("{}!{}", entry.dll_name, entry.func_name);

        // Format parameters BEFORE the handler runs (it may modify registers)
        let (params_plain, params_color) = if let Some(defs) = self.param_defs.get(&key) {
            (Self::format_params_plain(cpu, mem, defs),
             Self::format_params_color(cpu, mem, defs))
        } else {
            let fallback = format!("RCX=0x{:X}, RDX=0x{:X}, R8=0x{:X}, R9=0x{:X}",
                cpu.get_reg64(Register::RCX),
                cpu.get_reg64(Register::RDX),
                cpu.get_reg64(Register::R8),
                cpu.get_reg64(Register::R9));
            (fallback.clone(), fallback)
        };

        println!("{BOLD}{YELLOW}[API]{RESET} {BLUE}{}{RESET}!{BCYAN}{}{RESET}({params_color})",
            entry.dll_name, entry.func_name);

        // Collect structured findings before handler modifies state
        self.collect_findings(&entry.func_name, cpu, mem);

        self.call_log.push(ApiCall {
            dll_name: entry.dll_name.clone(),
            func_name: entry.func_name.clone(),
            params: params_plain,
        });

        let ctx = ApiContext {
            dll_name: entry.dll_name.clone(),
            func_name: entry.func_name.clone(),
        };

        if let Some(&handler) = self.handlers.get(&key) {
            let ret = handler(cpu, mem, &ctx);
            cpu.set_reg64(Register::RAX, ret);
        } else {
            cpu.set_reg64(Register::RAX, 0);
        }

        // Simulate RET: pop return address from stack
        let rsp = cpu.get_reg64(Register::RSP);
        let return_addr = mem.read_u64(rsp);
        cpu.rip = return_addr;
        cpu.set_reg64(Register::RSP, rsp + 8);

        // Check if this API should stop emulation
        if self.stop_on.iter().any(|s| s == &entry.func_name) {
            Some(DispatchResult::Stop(format!("{}!{}", entry.dll_name, entry.func_name)))
        } else {
            Some(DispatchResult::Continue)
        }
    }
}

/// Format a sockaddr_in struct: family(2) + port(2, big-endian) + ip(4, big-endian)
fn format_sockaddr(addr: u64, mem: &mut VirtualMemory) -> String {
    if addr == 0 {
        return "NULL".to_string();
    }
    let family = mem.read_u16(addr);
    if family == 2 {
        // AF_INET
        let port = u16::from_be(mem.read_u16(addr + 2));
        let ip0 = mem.read_u8(addr + 4);
        let ip1 = mem.read_u8(addr + 5);
        let ip2 = mem.read_u8(addr + 6);
        let ip3 = mem.read_u8(addr + 7);
        format!("{}.{}.{}.{}:{}", ip0, ip1, ip2, ip3, port)
    } else {
        format!("sockaddr(family={})", family)
    }
}

// ---------------------------------------------------------------------------
// Default API handler implementations
// ---------------------------------------------------------------------------

fn handle_load_library_a(cpu: &mut CpuState, mem: &mut VirtualMemory, _ctx: &ApiContext) -> u64 {
    let name_ptr = cpu.get_reg64(Register::RCX);
    let name = mem.read_string(name_ptr).to_lowercase();

    for dll in pe_env::get_dlls() {
        if dll.name.to_lowercase() == name
            || dll.name.to_lowercase().trim_end_matches(".dll") == name.trim_end_matches(".dll")
        {
            return dll.base;
        }
    }

    0x6000_0000
}

fn handle_load_library_w(cpu: &mut CpuState, mem: &mut VirtualMemory, _ctx: &ApiContext) -> u64 {
    let name_ptr = cpu.get_reg64(Register::RCX);
    let name = mem.read_wide_string(name_ptr).to_lowercase();

    for dll in pe_env::get_dlls() {
        if dll.name.to_lowercase() == name
            || dll.name.to_lowercase().trim_end_matches(".dll") == name.trim_end_matches(".dll")
        {
            return dll.base;
        }
    }

    0x6000_0000
}

fn handle_get_proc_address(cpu: &mut CpuState, mem: &mut VirtualMemory, _ctx: &ApiContext) -> u64 {
    let module_base = cpu.get_reg64(Register::RCX);
    let name_ptr = cpu.get_reg64(Register::RDX);

    if name_ptr < 0x10000 {
        return 0;
    }

    let name = mem.read_string(name_ptr);

    for dll in pe_env::get_dlls() {
        if dll.base == module_base {
            for (i, &func_name) in dll.exports.iter().enumerate() {
                if func_name == name {
                    return dll.base + 0x10000 + (i as u64) * 8;
                }
            }
        }
    }

    0
}

fn handle_virtual_alloc(cpu: &mut CpuState, mem: &mut VirtualMemory, _ctx: &ApiContext) -> u64 {
    let addr = cpu.get_reg64(Register::RCX);
    let size = cpu.get_reg64(Register::RDX);

    let alloc_size = if size == 0 { 0x1000 } else { size };
    if addr != 0 {
        mem.alloc_region(addr, alloc_size as usize);
        addr
    } else {
        let base = mem.find_free_region(0x0100_0000, alloc_size as usize, 0x1000);
        mem.alloc_region(base, alloc_size as usize);
        base
    }
}

fn handle_virtual_protect(_cpu: &mut CpuState, _mem: &mut VirtualMemory, _ctx: &ApiContext) -> u64 {
    1
}

fn handle_exit_process(_cpu: &mut CpuState, _mem: &mut VirtualMemory, _ctx: &ApiContext) -> u64 {
    0
}

fn handle_wait_for_single_object(_cpu: &mut CpuState, _mem: &mut VirtualMemory, _ctx: &ApiContext) -> u64 {
    0 // WAIT_OBJECT_0
}
