/*
 * APIARY Automatic YARA Rule Generator (Paper Algorithm 1 Reproduction)
 * Dataset: maniriho_2023 | d_MIN = 2
 * Raw Models: 274 | Synthesized Models: 198 (-27.74%)
 * Category Counts (Synthesized): Lambda=108, Delta=88, Gamma=1, Nu=1
 */


rule APIARY_maniriho_2023_Lambda_d2_0001 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "MessageBoxTimeoutA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0002 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "MessageBoxTimeoutA" ascii wide fullword
        $api3 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0003 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetAsyncKeyState" ascii wide fullword
        $api3 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0004 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CryptExportKey" ascii wide fullword
        $api1 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api2 = "WriteProcessMemory" ascii wide fullword
        $api3 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0005 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api3 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0006 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "GetKeyboardState" ascii wide fullword
        $api1 = "LookupPrivilegeValueW" ascii wide fullword
        $api2 = "NtQueryFullAttributesFile" ascii wide fullword
        $api3 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0007 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "UnhookWindowsHookEx" ascii wide fullword
        $api3 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0008 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "LoadStringA" ascii wide fullword
        $api3 = "SetFileAttributesW" ascii wide fullword
        $api4 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0009 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "MessageBoxTimeoutA" ascii wide fullword
        $api2 = "NtWriteFile" ascii wide fullword
        $api3 = "SetFileAttributesW" ascii wide fullword
        $api4 = "SetFilePointer" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0010 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "NtDuplicateObject" ascii wide fullword
        $api1 = "NtProtectVirtualMemory" ascii wide fullword
        $api2 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api4 = "WriteConsoleA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0011 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "MessageBoxTimeoutW" ascii wide fullword
        $api3 = "RegCreateKeyExA" ascii wide fullword
        $api4 = "RegSetValueExA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0012 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "GetKeyboardState" ascii wide fullword
        $api2 = "LoadStringA" ascii wide fullword
        $api3 = "RegSetValueExA" ascii wide fullword
        $api4 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0013 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "MessageBoxTimeoutA" ascii wide fullword
        $api3 = "UnhookWindowsHookEx" ascii wide fullword
        $api4 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0014 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "Process32FirstW" ascii wide fullword
        $api3 = "Process32NextW" ascii wide fullword
        $api4 = "RtlAddVectoredExceptionHandler" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0015 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "Process32FirstW" ascii wide fullword
        $api3 = "Process32NextW" ascii wide fullword
        $api4 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0016 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "LoadStringA" ascii wide fullword
        $api2 = "MessageBoxTimeoutA" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0017 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "FindResourceA" ascii wide fullword
        $api2 = "NtWriteFile" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0018 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "DeleteFileW" ascii wide fullword
        $api1 = "GetSystemDirectoryA" ascii wide fullword
        $api2 = "MessageBoxTimeoutA" ascii wide fullword
        $api3 = "RegSetValueExW" ascii wide fullword
        $api4 = "bind" ascii wide fullword
        $api5 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0019 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "GetFileVersionInfoExW" ascii wide fullword
        $api1 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $api2 = "UnhookWindowsHookEx" ascii wide fullword
        $api3 = "__exception__" ascii wide fullword
        $api4 = "bind" ascii wide fullword
        $api5 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0020 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "LoadStringA" ascii wide fullword
        $api3 = "MessageBoxTimeoutW" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0021 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "LoadStringA" ascii wide fullword
        $api2 = "MessageBoxTimeoutA" ascii wide fullword
        $api3 = "NtResumeThread" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0022 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "NtSetInformationFile" ascii wide fullword
        $api5 = "Process32FirstW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0023 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "NtProtectVirtualMemory" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api5 = "WriteConsoleA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0024 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "MessageBoxTimeoutA" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0025 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "FindResourceExA" ascii wide fullword
        $api2 = "RegSetValueExA" ascii wide fullword
        $api3 = "__exception__" ascii wide fullword
        $api4 = "bind" ascii wide fullword
        $api5 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0026 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "GetFileVersionInfoExW" ascii wide fullword
        $api2 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "WriteConsoleA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0027 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "FindResourceExA" ascii wide fullword
        $api3 = "MessageBoxTimeoutA" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0028 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "FindResourceA" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "__exception__" ascii wide fullword
        $api5 = "bind" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0029 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "FindResourceA" ascii wide fullword
        $api2 = "GetFileType" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "Process32FirstW" ascii wide fullword
        $api5 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0030 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "FindResourceA" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "OutputDebugStringA" ascii wide fullword
        $api5 = "RegSetValueExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0031 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "MessageBoxTimeoutA" ascii wide fullword
        $api3 = "SetEndOfFile" ascii wide fullword
        $api4 = "bind" ascii wide fullword
        $api5 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0032 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "Process32FirstW" ascii wide fullword
        $api3 = "Process32NextW" ascii wide fullword
        $api4 = "UnhookWindowsHookEx" ascii wide fullword
        $api5 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0033 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "LoadStringA" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "SetFileAttributesW" ascii wide fullword
        $api5 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0034 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindResourceExA" ascii wide fullword
        $api2 = "LoadStringA" ascii wide fullword
        $api3 = "NtQueryFullAttributesFile" ascii wide fullword
        $api4 = "UnhookWindowsHookEx" ascii wide fullword
        $api5 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0035 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "NtQueryDirectoryFile" ascii wide fullword
        $api1 = "RegSetValueExW" ascii wide fullword
        $api2 = "RtlAddVectoredContinueHandler" ascii wide fullword
        $api3 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api4 = "getsockname" ascii wide fullword
        $api5 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0036 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "NtWriteFile" ascii wide fullword
        $api3 = "UnhookWindowsHookEx" ascii wide fullword
        $api4 = "WriteProcessMemory" ascii wide fullword
        $api5 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0037 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "EnumWindows" ascii wide fullword
        $api2 = "FindResourceExA" ascii wide fullword
        $api3 = "NtSetInformationFile" ascii wide fullword
        $api4 = "RegSetValueExW" ascii wide fullword
        $api5 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0038 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "LoadStringA" ascii wide fullword
        $api2 = "NtWriteFile" ascii wide fullword
        $api3 = "SetFileAttributesW" ascii wide fullword
        $api4 = "SetFilePointer" ascii wide fullword
        $api5 = "SetWindowsHookExA" ascii wide fullword
        $api6 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0039 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileType" ascii wide fullword
        $api3 = "GetSystemDirectoryA" ascii wide fullword
        $api4 = "NtSetValueKey" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "SetEndOfFile" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0040 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "FindWindowW" ascii wide fullword
        $api3 = "MessageBoxTimeoutW" ascii wide fullword
        $api4 = "NtQueryDirectoryFile" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0041 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "GetUserNameW" ascii wide fullword
        $api2 = "OutputDebugStringA" ascii wide fullword
        $api3 = "UnhookWindowsHookEx" ascii wide fullword
        $api4 = "WriteProcessMemory" ascii wide fullword
        $api5 = "bind" ascii wide fullword
        $api6 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0042 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "RegCreateKeyExA" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0043 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "GetUserNameW" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "NtReadVirtualMemory" ascii wide fullword
        $api6 = "RtlAddVectoredExceptionHandler" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0044 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "RegCreateKeyExA" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0045 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "Process32FirstW" ascii wide fullword
        $api2 = "Process32NextW" ascii wide fullword
        $api3 = "SetWindowsHookExA" ascii wide fullword
        $api4 = "WriteProcessMemory" ascii wide fullword
        $api5 = "bind" ascii wide fullword
        $api6 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0046 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "Process32FirstW" ascii wide fullword
        $api5 = "Process32NextW" ascii wide fullword
        $api6 = "RegSetValueExA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0047 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "EnumWindows" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "LoadStringA" ascii wide fullword
        $api3 = "RegSetValueExW" ascii wide fullword
        $api4 = "SetWindowsHookExA" ascii wide fullword
        $api5 = "bind" ascii wide fullword
        $api6 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0048 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "UnhookWindowsHookEx" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0049 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindResourceExA" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "MessageBoxTimeoutA" ascii wide fullword
        $api5 = "NtResumeThread" ascii wide fullword
        $api6 = "NtWriteFile" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0050 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "GetNativeSystemInfo" ascii wide fullword
        $api3 = "NtDeviceIoControlFile" ascii wide fullword
        $api4 = "NtResumeThread" ascii wide fullword
        $api5 = "RegisterHotKey" ascii wide fullword
        $api6 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api7 = "SearchPathW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0051 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "SetFileAttributesW" ascii wide fullword
        $api6 = "WriteProcessMemory" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0052 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "NtQueryDirectoryFile" ascii wide fullword
        $api3 = "RegQueryValueExA" ascii wide fullword
        $api4 = "SetEndOfFile" ascii wide fullword
        $api5 = "__exception__" ascii wide fullword
        $api6 = "bind" ascii wide fullword
        $api7 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0053 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "LookupPrivilegeValueW" ascii wide fullword
        $api3 = "NtOpenDirectoryObject" ascii wide fullword
        $api4 = "NtResumeThread" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "RegQueryValueExA" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0054 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "LookupPrivilegeValueW" ascii wide fullword
        $api2 = "Process32FirstW" ascii wide fullword
        $api3 = "Process32NextW" ascii wide fullword
        $api4 = "WriteProcessMemory" ascii wide fullword
        $api5 = "__exception__" ascii wide fullword
        $api6 = "bind" ascii wide fullword
        $api7 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0055 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "FindResourceA" ascii wide fullword
        $api1 = "FindWindowW" ascii wide fullword
        $api2 = "GetFileVersionInfoW" ascii wide fullword
        $api3 = "GetKeyboardState" ascii wide fullword
        $api4 = "LoadStringA" ascii wide fullword
        $api5 = "NtProtectVirtualMemory" ascii wide fullword
        $api6 = "RegOpenKeyExA" ascii wide fullword
        $api7 = "RegQueryValueExA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0056 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "LoadStringA" ascii wide fullword
        $api2 = "NtReadVirtualMemory" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "RegCreateKeyExA" ascii wide fullword
        $api6 = "RegSetValueExA" ascii wide fullword
        $api7 = "RtlAddVectoredExceptionHandler" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0057 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "NtWriteFile" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "UnhookWindowsHookEx" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0058 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "GetNativeSystemInfo" ascii wide fullword
        $api2 = "NtQueryDirectoryFile" ascii wide fullword
        $api3 = "RtlAddVectoredContinueHandler" ascii wide fullword
        $api4 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "getsockname" ascii wide fullword
        $api7 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0059 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "LoadStringA" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtReadFile" ascii wide fullword
        $api5 = "NtSetInformationFile" ascii wide fullword
        $api6 = "SetWindowsHookExW" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0060 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "GetSystemWindowsDirectoryA" ascii wide fullword
        $api3 = "MessageBoxTimeoutA" ascii wide fullword
        $api4 = "NtResumeThread" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "RegSetValueExA" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0061 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "GetCursorPos" ascii wide fullword
        $api2 = "GetFileType" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "NtOpenKeyEx" ascii wide fullword
        $api5 = "RegSetValueExW" ascii wide fullword
        $api6 = "WriteProcessMemory" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0062 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "LookupPrivilegeValueW" ascii wide fullword
        $api2 = "NtProtectVirtualMemory" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "Process32FirstW" ascii wide fullword
        $api5 = "Process32NextW" ascii wide fullword
        $api6 = "RegOpenKeyExA" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0063 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "NtWriteFile" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "RegQueryValueExA" ascii wide fullword
        $api6 = "WriteProcessMemory" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0064 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "LookupPrivilegeValueW" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "WriteProcessMemory" ascii wide fullword
        $api6 = "bind" ascii wide fullword
        $api7 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0065 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api3 = "GetAsyncKeyState" ascii wide fullword
        $api4 = "LoadStringA" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "Process32FirstW" ascii wide fullword
        $api7 = "Process32NextW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0066 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetFileType" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "Process32FirstW" ascii wide fullword
        $api5 = "Process32NextW" ascii wide fullword
        $api6 = "SetWindowsHookExA" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0067 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "NtWriteFile" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "RegCreateKeyExA" ascii wide fullword
        $api6 = "RegDeleteKeyW" ascii wide fullword
        $api7 = "RegSetValueExA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0068 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "Process32FirstW" ascii wide fullword
        $api2 = "Process32NextW" ascii wide fullword
        $api3 = "RemoveDirectoryA" ascii wide fullword
        $api4 = "SetEndOfFile" ascii wide fullword
        $api5 = "WriteProcessMemory" ascii wide fullword
        $api6 = "bind" ascii wide fullword
        $api7 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0069 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileVersionInfoExW" ascii wide fullword
        $api3 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "RegCreateKeyExA" ascii wide fullword
        $api6 = "RegSetValueExA" ascii wide fullword
        $api7 = "RegSetValueExW" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0070 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindResourceA" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "SetEndOfFile" ascii wide fullword
        $api7 = "SetFileAttributesW" ascii wide fullword
        $api8 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0071 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "NtResumeThread" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "RegSetValueExW" ascii wide fullword
        $api7 = "ShellExecuteExW" ascii wide fullword
        $api8 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0072 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "Process32FirstW" ascii wide fullword
        $api5 = "Process32NextW" ascii wide fullword
        $api6 = "RegSetValueExA" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0073 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetCursorPos" ascii wide fullword
        $api3 = "GetFileType" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "Process32FirstW" ascii wide fullword
        $api7 = "Process32NextW" ascii wide fullword
        $api8 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0074 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api3 = "NtQueryDirectoryFile" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "Process32FirstW" ascii wide fullword
        $api6 = "Process32NextW" ascii wide fullword
        $api7 = "RegQueryValueExA" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0075 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "SetFileAttributesW" ascii wide fullword
        $api7 = "UnhookWindowsHookEx" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0076 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "FindResourceA" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetFileType" ascii wide fullword
        $api5 = "LoadStringA" ascii wide fullword
        $api6 = "NtWriteFile" ascii wide fullword
        $api7 = "OutputDebugStringA" ascii wide fullword
        $api8 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0077 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "Process32FirstW" ascii wide fullword
        $api5 = "Process32NextW" ascii wide fullword
        $api6 = "RegCreateKeyExA" ascii wide fullword
        $api7 = "RegSetValueExA" ascii wide fullword
        $api8 = "SetFilePointer" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0078 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "SetWindowsHookExA" ascii wide fullword
        $api7 = "UnhookWindowsHookEx" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0079 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "FindResourceA" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "RegSetValueExW" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0080 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "LoadStringA" ascii wide fullword
        $api2 = "NtProtectVirtualMemory" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "OleInitialize" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "SetWindowsHookExA" ascii wide fullword
        $api7 = "UnhookWindowsHookEx" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0081 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "RegSetValueExA" ascii wide fullword
        $api6 = "SetFileAttributesW" ascii wide fullword
        $api7 = "UnhookWindowsHookEx" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0082 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetFileType" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "Process32FirstW" ascii wide fullword
        $api6 = "Process32NextW" ascii wide fullword
        $api7 = "SetWindowsHookExA" ascii wide fullword
        $api8 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0083 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "OutputDebugStringA" ascii wide fullword
        $api5 = "Process32FirstW" ascii wide fullword
        $api6 = "Process32NextW" ascii wide fullword
        $api7 = "RegQueryValueExA" ascii wide fullword
        $api8 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0084 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CreateThread" ascii wide fullword
        $api3 = "FindResourceExA" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "GetSystemDirectoryA" ascii wide fullword
        $api6 = "GetTempPathW" ascii wide fullword
        $api7 = "RemoveDirectoryA" ascii wide fullword
        $api8 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0085 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "NtQueryDirectoryFile" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "RegSetValueExW" ascii wide fullword
        $api7 = "SetFileAttributesW" ascii wide fullword
        $api8 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0086 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "Process32FirstW" ascii wide fullword
        $api6 = "Process32NextW" ascii wide fullword
        $api7 = "RegSetValueExA" ascii wide fullword
        $api8 = "SetFilePointer" ascii wide fullword
        $api9 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0087 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "EnumWindows" ascii wide fullword
        $api3 = "GetFileType" ascii wide fullword
        $api4 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api5 = "GetFileVersionInfoW" ascii wide fullword
        $api6 = "GetNativeSystemInfo" ascii wide fullword
        $api7 = "NtWriteFile" ascii wide fullword
        $api8 = "RegQueryInfoKeyW" ascii wide fullword
        $api9 = "RegSetValueExA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0088 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtWriteFile" ascii wide fullword
        $api4 = "Process32FirstW" ascii wide fullword
        $api5 = "Process32NextW" ascii wide fullword
        $api6 = "SetFileAttributesW" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
        $api9 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0089 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "GetFileType" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtWriteFile" ascii wide fullword
        $api5 = "Process32FirstW" ascii wide fullword
        $api6 = "Process32NextW" ascii wide fullword
        $api7 = "RegQueryValueExA" ascii wide fullword
        $api8 = "WSAStartup" ascii wide fullword
        $api9 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0090 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CoUninitialize" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api3 = "GetCursorPos" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtProtectVirtualMemory" ascii wide fullword
        $api6 = "Process32FirstW" ascii wide fullword
        $api7 = "Process32NextW" ascii wide fullword
        $api8 = "SetWindowsHookExW" ascii wide fullword
        $api9 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0091 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtEnumerateKey" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "Process32FirstW" ascii wide fullword
        $api7 = "Process32NextW" ascii wide fullword
        $api8 = "SetFilePointer" ascii wide fullword
        $api9 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0092 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtSetInformationFile" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "Process32FirstW" ascii wide fullword
        $api7 = "Process32NextW" ascii wide fullword
        $api8 = "RegCreateKeyExA" ascii wide fullword
        $api9 = "SetFileAttributesW" ascii wide fullword
        $api10 = "SetFilePointer" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0093 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindResourceA" ascii wide fullword
        $api5 = "NtQueryDirectoryFile" ascii wide fullword
        $api6 = "NtWriteFile" ascii wide fullword
        $api7 = "RegSetValueExW" ascii wide fullword
        $api8 = "SetEndOfFile" ascii wide fullword
        $api9 = "SetFileAttributesW" ascii wide fullword
        $api10 = "SetFilePointerEx" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0094 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetFileVersionInfoW" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "GlobalMemoryStatusEx" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtReadFile" ascii wide fullword
        $api7 = "NtResumeThread" ascii wide fullword
        $api8 = "NtSetInformationFile" ascii wide fullword
        $api9 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api10 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0095 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "DeleteFileW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetUserNameW" ascii wide fullword
        $api4 = "NtResumeThread" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "RegCreateKeyExA" ascii wide fullword
        $api7 = "RegSetValueExA" ascii wide fullword
        $api8 = "RegSetValueExW" ascii wide fullword
        $api9 = "SetEndOfFile" ascii wide fullword
        $api10 = "WSAStartup" ascii wide fullword
        $api11 = "getsockname" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0096 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "NtProtectVirtualMemory" ascii wide fullword
        $api1 = "NtResumeThread" ascii wide fullword
        $api2 = "NtSetInformationFile" ascii wide fullword
        $api3 = "Process32FirstW" ascii wide fullword
        $api4 = "Process32NextW" ascii wide fullword
        $api5 = "RegOpenKeyExA" ascii wide fullword
        $api6 = "RegQueryValueExA" ascii wide fullword
        $api7 = "RegSetValueExW" ascii wide fullword
        $api8 = "SetFileTime" ascii wide fullword
        $api9 = "WSAStartup" ascii wide fullword
        $api10 = "setsockopt" ascii wide fullword
        $api11 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0097 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "GlobalMemoryStatusEx" ascii wide fullword
        $api4 = "NtResumeThread" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "Process32FirstW" ascii wide fullword
        $api7 = "Process32NextW" ascii wide fullword
        $api8 = "RegQueryValueExA" ascii wide fullword
        $api9 = "RegSetValueExW" ascii wide fullword
        $api10 = "WSAStartup" ascii wide fullword
        $api11 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0098 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "GetDiskFreeSpaceW" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "GetSystemDirectoryA" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtProtectVirtualMemory" ascii wide fullword
        $api6 = "NtWriteFile" ascii wide fullword
        $api7 = "Process32FirstW" ascii wide fullword
        $api8 = "Process32NextW" ascii wide fullword
        $api9 = "RegQueryValueExA" ascii wide fullword
        $api10 = "RegSetValueExW" ascii wide fullword
        $api11 = "WSAStartup" ascii wide fullword
        $api12 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0099 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileVersionInfoW" ascii wide fullword
        $api3 = "LoadStringA" ascii wide fullword
        $api4 = "NtCreateMutant" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtProtectVirtualMemory" ascii wide fullword
        $api7 = "NtQueryDirectoryFile" ascii wide fullword
        $api8 = "OleInitialize" ascii wide fullword
        $api9 = "SendNotifyMessageW" ascii wide fullword
        $api10 = "SetWindowsHookExA" ascii wide fullword
        $api11 = "SetWindowsHookExW" ascii wide fullword
        $api12 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0100 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetNativeSystemInfo" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "NtResumeThread" ascii wide fullword
        $api6 = "Process32FirstW" ascii wide fullword
        $api7 = "Process32NextW" ascii wide fullword
        $api8 = "RegOpenKeyExA" ascii wide fullword
        $api9 = "RegQueryValueExA" ascii wide fullword
        $api10 = "bind" ascii wide fullword
        $api11 = "getsockname" ascii wide fullword
        $api12 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0101 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "FindResourceW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "GetNativeSystemInfo" ascii wide fullword
        $api3 = "GlobalMemoryStatusEx" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "NtDeviceIoControlFile" ascii wide fullword
        $api6 = "NtOpenDirectoryObject" ascii wide fullword
        $api7 = "NtProtectVirtualMemory" ascii wide fullword
        $api8 = "NtResumeThread" ascii wide fullword
        $api9 = "NtSetInformationFile" ascii wide fullword
        $api10 = "WSAStartup" ascii wide fullword
        $api11 = "bind" ascii wide fullword
        $api12 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0102 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "GetCursorPos" ascii wide fullword
        $api4 = "GetFileType" ascii wide fullword
        $api5 = "GetFileVersionInfoW" ascii wide fullword
        $api6 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api7 = "NtQueryDirectoryFile" ascii wide fullword
        $api8 = "NtWriteFile" ascii wide fullword
        $api9 = "RegSetValueExW" ascii wide fullword
        $api10 = "ShellExecuteExW" ascii wide fullword
        $api11 = "WSAStartup" ascii wide fullword
        $api12 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0103 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api5 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtQueryDirectoryFile" ascii wide fullword
        $api8 = "NtSetInformationFile" ascii wide fullword
        $api9 = "NtWriteFile" ascii wide fullword
        $api10 = "Process32FirstW" ascii wide fullword
        $api11 = "RegQueryValueExA" ascii wide fullword
        $api12 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0104 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "DeleteFileW" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "GetTempPathW" ascii wide fullword
        $api5 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api6 = "NtWriteFile" ascii wide fullword
        $api7 = "RegSetValueExW" ascii wide fullword
        $api8 = "SearchPathW" ascii wide fullword
        $api9 = "ShellExecuteExW" ascii wide fullword
        $api10 = "WSAStartup" ascii wide fullword
        $api11 = "getsockname" ascii wide fullword
        $api12 = "setsockopt" ascii wide fullword
        $api13 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0105 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "GetFileType" ascii wide fullword
        $api4 = "GetFileVersionInfoW" ascii wide fullword
        $api5 = "GetNativeSystemInfo" ascii wide fullword
        $api6 = "GlobalMemoryStatusEx" ascii wide fullword
        $api7 = "NtDeviceIoControlFile" ascii wide fullword
        $api8 = "NtEnumerateKey" ascii wide fullword
        $api9 = "NtEnumerateValueKey" ascii wide fullword
        $api10 = "NtReadFile" ascii wide fullword
        $api11 = "NtResumeThread" ascii wide fullword
        $api12 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api13 = "SetFilePointerEx" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0106 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetFileVersionInfoW" ascii wide fullword
        $api5 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api6 = "LookupPrivilegeValueW" ascii wide fullword
        $api7 = "NtQueryDirectoryFile" ascii wide fullword
        $api8 = "NtResumeThread" ascii wide fullword
        $api9 = "RegSetValueExW" ascii wide fullword
        $api10 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api11 = "SetFilePointerEx" ascii wide fullword
        $api12 = "ShellExecuteExW" ascii wide fullword
        $api13 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0107 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "DeleteFileW" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api5 = "NtSetInformationFile" ascii wide fullword
        $api6 = "NtWriteFile" ascii wide fullword
        $api7 = "RegQueryValueExA" ascii wide fullword
        $api8 = "RegSetValueExW" ascii wide fullword
        $api9 = "SearchPathW" ascii wide fullword
        $api10 = "SetEndOfFile" ascii wide fullword
        $api11 = "ShellExecuteExW" ascii wide fullword
        $api12 = "WSAStartup" ascii wide fullword
        $api13 = "bind" ascii wide fullword
        $api14 = "getsockname" ascii wide fullword
        $api15 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Lambda_d2_0108 {
    meta:
        dataset = "maniriho_2023"
        category = "Lambda"
        d_min = 2
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "EnumWindows" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindWindowExW" ascii wide fullword
        $api5 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api6 = "GetFileVersionInfoW" ascii wide fullword
        $api7 = "GetNativeSystemInfo" ascii wide fullword
        $api8 = "GetTempPathW" ascii wide fullword
        $api9 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api10 = "NtDelayExecution" ascii wide fullword
        $api11 = "NtQueryDirectoryFile" ascii wide fullword
        $api12 = "NtReadFile" ascii wide fullword
        $api13 = "NtResumeThread" ascii wide fullword
        $api14 = "RegSetValueExW" ascii wide fullword
        $api15 = "SearchPathW" ascii wide fullword
        $api16 = "SetFilePointerEx" ascii wide fullword
        $api17 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Delta_d2_0109 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "__exception__" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
    condition:
        $api0 and (not $api1) and (not $api2)
}

rule APIARY_maniriho_2023_Delta_d2_0110 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "NtClose" ascii wide fullword
        $api1 = "__exception__" ascii wide fullword
        $api2 = "NtQueryValueKey" ascii wide fullword
        $api3 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        $api0 and $api1 and (not $api2) and (not $api3)
}

rule APIARY_maniriho_2023_Delta_d2_0111 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api1 = "__exception__" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtClose" ascii wide fullword
    condition:
        $api0 and $api1 and (not $api2) and (not $api3)
}

rule APIARY_maniriho_2023_Delta_d2_0112 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "NtAllocateVirtualMemory" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtFreeVirtualMemory" ascii wide fullword
        $api4 = "LdrGetDllHandle" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and (not $api4)
}

rule APIARY_maniriho_2023_Delta_d2_0113 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api1 = "NtAllocateVirtualMemory" ascii wide fullword
        $api2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api3 = "LdrGetDllHandle" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtFreeVirtualMemory" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and (not $api3) and (not $api4) and (not $api5)
}

rule APIARY_maniriho_2023_Delta_d2_0114 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "NtAllocateVirtualMemory" ascii wide fullword
        $api2 = "NtFreeVirtualMemory" ascii wide fullword
        $api3 = "RegCreateKeyExW" ascii wide fullword
        $api4 = "__exception__" ascii wide fullword
        $api5 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and (not $api5)
}

rule APIARY_maniriho_2023_Delta_d2_0115 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetNativeSystemInfo" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtQueryInformationFile" ascii wide fullword
        $api4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api5 = "CoInitializeEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and (not $api5)
}

rule APIARY_maniriho_2023_Delta_d2_0116 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "NtClose" ascii wide fullword
        $api1 = "NtOpenFile" ascii wide fullword
        $api2 = "NtOpenKey" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "NtQueryInformationFile" ascii wide fullword
        $api5 = "NtQueryValueKey" ascii wide fullword
        $api6 = "LdrGetDllHandle" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and (not $api6)
}

rule APIARY_maniriho_2023_Delta_d2_0117 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetSystemDirectoryA" ascii wide fullword
        $api2 = "NtAllocateVirtualMemory" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and (not $api6)
}

rule APIARY_maniriho_2023_Delta_d2_0118 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetNativeSystemInfo" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtClose" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "__exception__" ascii wide fullword
        $api6 = "NtOpenSection" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and (not $api6)
}

rule APIARY_maniriho_2023_Delta_d2_0119 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "NtClose" ascii wide fullword
        $api1 = "NtOpenFile" ascii wide fullword
        $api2 = "NtOpenKey" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "NtQueryInformationFile" ascii wide fullword
        $api5 = "NtQueryValueKey" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
        $api7 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and (not $api7)
}

rule APIARY_maniriho_2023_Delta_d2_0120 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtFreeVirtualMemory" ascii wide fullword
        $api6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api7 = "NtOpenKey" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and (not $api7)
}

rule APIARY_maniriho_2023_Delta_d2_0121 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "NtAllocateVirtualMemory" ascii wide fullword
        $api3 = "NtClose" ascii wide fullword
        $api4 = "NtCreateFile" ascii wide fullword
        $api5 = "NtFreeVirtualMemory" ascii wide fullword
        $api6 = "NtReadFile" ascii wide fullword
        $api7 = "NtWriteFile" ascii wide fullword
        $api8 = "CoInitializeEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and (not $api8)
}

rule APIARY_maniriho_2023_Delta_d2_0122 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileAttributesW" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtClose" ascii wide fullword
        $api4 = "NtOpenKey" ascii wide fullword
        $api5 = "NtOpenSection" ascii wide fullword
        $api6 = "NtQueryValueKey" ascii wide fullword
        $api7 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api8 = "NtCreateFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and (not $api8)
}

rule APIARY_maniriho_2023_Delta_d2_0123 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "GetSystemDirectoryA" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtClose" ascii wide fullword
        $api4 = "NtDuplicateObject" ascii wide fullword
        $api5 = "NtOpenDirectoryObject" ascii wide fullword
        $api6 = "NtResumeThread" ascii wide fullword
        $api7 = "RegOpenKeyExA" ascii wide fullword
        $api8 = "RegSetValueExA" ascii wide fullword
        $api9 = "__exception__" ascii wide fullword
        $api10 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and (not $api10)
}

rule APIARY_maniriho_2023_Delta_d2_0124 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "LdrGetDllHandle" ascii wide fullword
        $api1 = "LoadStringA" ascii wide fullword
        $api2 = "NtAllocateVirtualMemory" ascii wide fullword
        $api3 = "NtClose" ascii wide fullword
        $api4 = "NtCreateFile" ascii wide fullword
        $api5 = "NtOpenKey" ascii wide fullword
        $api6 = "NtProtectVirtualMemory" ascii wide fullword
        $api7 = "NtQueryValueKey" ascii wide fullword
        $api8 = "SetErrorMode" ascii wide fullword
        $api9 = "__exception__" ascii wide fullword
        $api10 = "FindResourceExW" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and (not $api10)
}

rule APIARY_maniriho_2023_Delta_d2_0125 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtOpenKey" ascii wide fullword
        $api7 = "NtProtectVirtualMemory" ascii wide fullword
        $api8 = "NtQueryValueKey" ascii wide fullword
        $api9 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api10 = "NtFreeVirtualMemory" ascii wide fullword
        $api11 = "NtOpenKeyEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and (not $api10) and (not $api11)
}

rule APIARY_maniriho_2023_Delta_d2_0126 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileSize" ascii wide fullword
        $api2 = "NtAllocateVirtualMemory" ascii wide fullword
        $api3 = "NtClose" ascii wide fullword
        $api4 = "NtCreateFile" ascii wide fullword
        $api5 = "NtCreateMutant" ascii wide fullword
        $api6 = "NtOpenDirectoryObject" ascii wide fullword
        $api7 = "NtQueryDirectoryFile" ascii wide fullword
        $api8 = "NtReadFile" ascii wide fullword
        $api9 = "NtWriteFile" ascii wide fullword
        $api10 = "RegOpenKeyExA" ascii wide fullword
        $api11 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and (not $api11)
}

rule APIARY_maniriho_2023_Delta_d2_0127 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtFreeVirtualMemory" ascii wide fullword
        $api6 = "NtOpenKey" ascii wide fullword
        $api7 = "NtProtectVirtualMemory" ascii wide fullword
        $api8 = "NtQueryValueKey" ascii wide fullword
        $api9 = "SetErrorMode" ascii wide fullword
        $api10 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api11 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and (not $api11)
}

rule APIARY_maniriho_2023_Delta_d2_0128 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "MessageBoxTimeoutW" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtOpenKey" ascii wide fullword
        $api7 = "NtQueryValueKey" ascii wide fullword
        $api8 = "NtReadFile" ascii wide fullword
        $api9 = "SetFilePointerEx" ascii wide fullword
        $api10 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api11 = "NtOpenSection" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and (not $api11)
}

rule APIARY_maniriho_2023_Delta_d2_0129 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoUninitialize" ascii wide fullword
        $api1 = "DrawTextExW" ascii wide fullword
        $api2 = "EnumWindows" ascii wide fullword
        $api3 = "FindResourceExW" ascii wide fullword
        $api4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api5 = "LdrGetDllHandle" ascii wide fullword
        $api6 = "MessageBoxTimeoutW" ascii wide fullword
        $api7 = "NtAllocateVirtualMemory" ascii wide fullword
        $api8 = "NtClose" ascii wide fullword
        $api9 = "NtOpenKey" ascii wide fullword
        $api10 = "NtQueryValueKey" ascii wide fullword
        $api11 = "NtOpenSection" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and (not $api11)
}

rule APIARY_maniriho_2023_Delta_d2_0130 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileAttributesW" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtOpenKey" ascii wide fullword
        $api7 = "NtProtectVirtualMemory" ascii wide fullword
        $api8 = "NtQueryValueKey" ascii wide fullword
        $api9 = "NtReadFile" ascii wide fullword
        $api10 = "NtWriteFile" ascii wide fullword
        $api11 = "SetErrorMode" ascii wide fullword
        $api12 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and (not $api12)
}

rule APIARY_maniriho_2023_Delta_d2_0131 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtFreeVirtualMemory" ascii wide fullword
        $api7 = "NtQueryDirectoryFile" ascii wide fullword
        $api8 = "NtReadFile" ascii wide fullword
        $api9 = "NtSetInformationFile" ascii wide fullword
        $api10 = "NtWriteFile" ascii wide fullword
        $api11 = "SetFilePointer" ascii wide fullword
        $api12 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and (not $api12)
}

rule APIARY_maniriho_2023_Delta_d2_0132 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileType" ascii wide fullword
        $api2 = "NtAllocateVirtualMemory" ascii wide fullword
        $api3 = "NtClose" ascii wide fullword
        $api4 = "NtCreateFile" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtFreeVirtualMemory" ascii wide fullword
        $api7 = "NtQueryDirectoryFile" ascii wide fullword
        $api8 = "NtReadFile" ascii wide fullword
        $api9 = "NtWriteFile" ascii wide fullword
        $api10 = "SetFilePointer" ascii wide fullword
        $api11 = "WriteConsoleA" ascii wide fullword
        $api12 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and (not $api12)
}

rule APIARY_maniriho_2023_Delta_d2_0133 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileAttributesW" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "MessageBoxTimeoutW" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtOpenFile" ascii wide fullword
        $api7 = "NtOpenKey" ascii wide fullword
        $api8 = "NtQueryDirectoryFile" ascii wide fullword
        $api9 = "NtQueryValueKey" ascii wide fullword
        $api10 = "SetErrorMode" ascii wide fullword
        $api11 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api12 = "CoInitializeEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and (not $api12)
}

rule APIARY_maniriho_2023_Delta_d2_0134 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateMutant" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtOpenDirectoryObject" ascii wide fullword
        $api8 = "NtOpenKey" ascii wide fullword
        $api9 = "NtProtectVirtualMemory" ascii wide fullword
        $api10 = "NtQueryValueKey" ascii wide fullword
        $api11 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api12 = "NtOpenSection" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and (not $api12)
}

rule APIARY_maniriho_2023_Delta_d2_0135 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api1 = "IsDebuggerPresent" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtFreeVirtualMemory" ascii wide fullword
        $api7 = "NtOpenKey" ascii wide fullword
        $api8 = "NtProtectVirtualMemory" ascii wide fullword
        $api9 = "NtQueryValueKey" ascii wide fullword
        $api10 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api11 = "CoInitializeEx" ascii wide fullword
        $api12 = "LookupAccountSidW" ascii wide fullword
        $api13 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and (not $api11) and (not $api12) and (not $api13)
}

rule APIARY_maniriho_2023_Delta_d2_0136 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtFreeVirtualMemory" ascii wide fullword
        $api7 = "NtOpenDirectoryObject" ascii wide fullword
        $api8 = "NtOpenKey" ascii wide fullword
        $api9 = "NtProtectVirtualMemory" ascii wide fullword
        $api10 = "NtQueryValueKey" ascii wide fullword
        $api11 = "SetErrorMode" ascii wide fullword
        $api12 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api13 = "CoInitializeEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and (not $api13)
}

rule APIARY_maniriho_2023_Delta_d2_0137 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileAttributesW" ascii wide fullword
        $api3 = "GetFileType" ascii wide fullword
        $api4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api5 = "LdrGetDllHandle" ascii wide fullword
        $api6 = "NtAllocateVirtualMemory" ascii wide fullword
        $api7 = "NtClose" ascii wide fullword
        $api8 = "NtDelayExecution" ascii wide fullword
        $api9 = "NtOpenKey" ascii wide fullword
        $api10 = "NtQueryValueKey" ascii wide fullword
        $api11 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api12 = "WriteConsoleA" ascii wide fullword
        $api13 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and (not $api13)
}

rule APIARY_maniriho_2023_Delta_d2_0138 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "GetSystemDirectoryA" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtOpenKey" ascii wide fullword
        $api7 = "NtOpenMutant" ascii wide fullword
        $api8 = "NtProtectVirtualMemory" ascii wide fullword
        $api9 = "NtQueryValueKey" ascii wide fullword
        $api10 = "NtReadFile" ascii wide fullword
        $api11 = "NtWriteFile" ascii wide fullword
        $api12 = "RegCreateKeyExA" ascii wide fullword
        $api13 = "RegSetValueExA" ascii wide fullword
        $api14 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and (not $api14)
}

rule APIARY_maniriho_2023_Delta_d2_0139 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoUninitialize" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "FindResourceW" ascii wide fullword
        $api3 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api4 = "LdrGetDllHandle" ascii wide fullword
        $api5 = "MessageBoxTimeoutW" ascii wide fullword
        $api6 = "NtAllocateVirtualMemory" ascii wide fullword
        $api7 = "NtClose" ascii wide fullword
        $api8 = "NtFreeVirtualMemory" ascii wide fullword
        $api9 = "NtOpenKey" ascii wide fullword
        $api10 = "NtQueryValueKey" ascii wide fullword
        $api11 = "OleInitialize" ascii wide fullword
        $api12 = "SetErrorMode" ascii wide fullword
        $api13 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api14 = "CreateActCtxW" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and (not $api14)
}

rule APIARY_maniriho_2023_Delta_d2_0140 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "LdrGetDllHandle" ascii wide fullword
        $api5 = "LoadStringA" ascii wide fullword
        $api6 = "NtAllocateVirtualMemory" ascii wide fullword
        $api7 = "NtClose" ascii wide fullword
        $api8 = "NtCreateFile" ascii wide fullword
        $api9 = "NtOpenKey" ascii wide fullword
        $api10 = "NtQueryValueKey" ascii wide fullword
        $api11 = "NtWriteFile" ascii wide fullword
        $api12 = "RegCreateKeyExA" ascii wide fullword
        $api13 = "RegOpenKeyExA" ascii wide fullword
        $api14 = "SetFilePointer" ascii wide fullword
        $api15 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and (not $api15)
}

rule APIARY_maniriho_2023_Delta_d2_0141 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api1 = "GetFileAttributesW" ascii wide fullword
        $api2 = "GetFileType" ascii wide fullword
        $api3 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api4 = "GetTempPathW" ascii wide fullword
        $api5 = "NtAllocateVirtualMemory" ascii wide fullword
        $api6 = "NtClose" ascii wide fullword
        $api7 = "NtCreateFile" ascii wide fullword
        $api8 = "NtCreateMutant" ascii wide fullword
        $api9 = "NtFreeVirtualMemory" ascii wide fullword
        $api10 = "NtOpenDirectoryObject" ascii wide fullword
        $api11 = "NtOpenMutant" ascii wide fullword
        $api12 = "NtWriteFile" ascii wide fullword
        $api13 = "Process32FirstW" ascii wide fullword
        $api14 = "Process32NextW" ascii wide fullword
        $api15 = "SetErrorMode" ascii wide fullword
        $api16 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and (not $api16)
}

rule APIARY_maniriho_2023_Delta_d2_0142 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "GetFileAttributesW" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "LdrGetDllHandle" ascii wide fullword
        $api6 = "NtAllocateVirtualMemory" ascii wide fullword
        $api7 = "NtClose" ascii wide fullword
        $api8 = "NtCreateFile" ascii wide fullword
        $api9 = "NtFreeVirtualMemory" ascii wide fullword
        $api10 = "NtOpenKey" ascii wide fullword
        $api11 = "NtQueryValueKey" ascii wide fullword
        $api12 = "NtReadFile" ascii wide fullword
        $api13 = "NtWriteFile" ascii wide fullword
        $api14 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api15 = "__exception__" ascii wide fullword
        $api16 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and (not $api16)
}

rule APIARY_maniriho_2023_Delta_d2_0143 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileAttributesW" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api4 = "LdrGetDllHandle" ascii wide fullword
        $api5 = "NtAllocateVirtualMemory" ascii wide fullword
        $api6 = "NtClose" ascii wide fullword
        $api7 = "NtCreateFile" ascii wide fullword
        $api8 = "NtCreateMutant" ascii wide fullword
        $api9 = "NtFreeVirtualMemory" ascii wide fullword
        $api10 = "NtOpenKey" ascii wide fullword
        $api11 = "NtOpenKeyEx" ascii wide fullword
        $api12 = "NtProtectVirtualMemory" ascii wide fullword
        $api13 = "NtQueryValueKey" ascii wide fullword
        $api14 = "NtReadFile" ascii wide fullword
        $api15 = "NtWriteFile" ascii wide fullword
        $api16 = "SetErrorMode" ascii wide fullword
        $api17 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and (not $api17)
}

rule APIARY_maniriho_2023_Delta_d2_0144 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindResourceA" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtDeviceIoControlFile" ascii wide fullword
        $api7 = "NtDuplicateObject" ascii wide fullword
        $api8 = "NtOpenFile" ascii wide fullword
        $api9 = "NtOpenKey" ascii wide fullword
        $api10 = "NtProtectVirtualMemory" ascii wide fullword
        $api11 = "NtQueryValueKey" ascii wide fullword
        $api12 = "NtWriteFile" ascii wide fullword
        $api13 = "WSAStartup" ascii wide fullword
        $api14 = "closesocket" ascii wide fullword
        $api15 = "setsockopt" ascii wide fullword
        $api16 = "socket" ascii wide fullword
        $api17 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and (not $api17)
}

rule APIARY_maniriho_2023_Delta_d2_0145 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "GetBestInterfaceEx" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "GetFileType" ascii wide fullword
        $api4 = "NtAllocateVirtualMemory" ascii wide fullword
        $api5 = "NtClose" ascii wide fullword
        $api6 = "NtCreateFile" ascii wide fullword
        $api7 = "NtDeviceIoControlFile" ascii wide fullword
        $api8 = "NtDuplicateObject" ascii wide fullword
        $api9 = "NtFreeVirtualMemory" ascii wide fullword
        $api10 = "NtProtectVirtualMemory" ascii wide fullword
        $api11 = "NtReadFile" ascii wide fullword
        $api12 = "NtWriteFile" ascii wide fullword
        $api13 = "SetFilePointer" ascii wide fullword
        $api14 = "WSAStartup" ascii wide fullword
        $api15 = "closesocket" ascii wide fullword
        $api16 = "setsockopt" ascii wide fullword
        $api17 = "socket" ascii wide fullword
        $api18 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and (not $api18)
}

rule APIARY_maniriho_2023_Delta_d2_0146 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetFileAttributesW" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api5 = "GetTempPathW" ascii wide fullword
        $api6 = "LdrGetDllHandle" ascii wide fullword
        $api7 = "NtAllocateVirtualMemory" ascii wide fullword
        $api8 = "NtClose" ascii wide fullword
        $api9 = "NtCreateFile" ascii wide fullword
        $api10 = "NtDuplicateObject" ascii wide fullword
        $api11 = "NtFreeVirtualMemory" ascii wide fullword
        $api12 = "NtOpenKey" ascii wide fullword
        $api13 = "NtQueryValueKey" ascii wide fullword
        $api14 = "NtReadFile" ascii wide fullword
        $api15 = "NtResumeThread" ascii wide fullword
        $api16 = "NtWriteFile" ascii wide fullword
        $api17 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api18 = "CreateActCtxW" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and (not $api18)
}

rule APIARY_maniriho_2023_Delta_d2_0147 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "GetFileAttributesW" ascii wide fullword
        $api2 = "GetFileType" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtFreeVirtualMemory" ascii wide fullword
        $api8 = "NtOpenKey" ascii wide fullword
        $api9 = "NtProtectVirtualMemory" ascii wide fullword
        $api10 = "NtQueryValueKey" ascii wide fullword
        $api11 = "NtWriteFile" ascii wide fullword
        $api12 = "RegCreateKeyExA" ascii wide fullword
        $api13 = "RegOpenKeyExA" ascii wide fullword
        $api14 = "RegQueryValueExA" ascii wide fullword
        $api15 = "RegSetValueExA" ascii wide fullword
        $api16 = "SetFileAttributesW" ascii wide fullword
        $api17 = "SetFilePointer" ascii wide fullword
        $api18 = "__exception__" ascii wide fullword
        $api19 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and (not $api19)
}

rule APIARY_maniriho_2023_Delta_d2_0148 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateActCtxW" ascii wide fullword
        $api2 = "DrawTextExW" ascii wide fullword
        $api3 = "FindResourceA" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetCursorPos" ascii wide fullword
        $api6 = "GetForegroundWindow" ascii wide fullword
        $api7 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api8 = "LdrGetDllHandle" ascii wide fullword
        $api9 = "NtAllocateVirtualMemory" ascii wide fullword
        $api10 = "NtClose" ascii wide fullword
        $api11 = "NtCreateFile" ascii wide fullword
        $api12 = "NtFreeVirtualMemory" ascii wide fullword
        $api13 = "NtOpenKey" ascii wide fullword
        $api14 = "NtOpenMutant" ascii wide fullword
        $api15 = "NtOpenSection" ascii wide fullword
        $api16 = "NtQueryValueKey" ascii wide fullword
        $api17 = "SetErrorMode" ascii wide fullword
        $api18 = "SetWindowsHookExA" ascii wide fullword
        $api19 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and (not $api19)
}

rule APIARY_maniriho_2023_Delta_d2_0149 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "DrawTextExA" ascii wide fullword
        $api2 = "DrawTextExW" ascii wide fullword
        $api3 = "FindResourceA" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetCursorPos" ascii wide fullword
        $api6 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api7 = "GetFileVersionInfoW" ascii wide fullword
        $api8 = "GetKeyState" ascii wide fullword
        $api9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api10 = "LdrGetDllHandle" ascii wide fullword
        $api11 = "LoadStringA" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtCreateMutant" ascii wide fullword
        $api16 = "NtFreeVirtualMemory" ascii wide fullword
        $api17 = "NtOpenKey" ascii wide fullword
        $api18 = "NtOpenMutant" ascii wide fullword
        $api19 = "NtQueryValueKey" ascii wide fullword
        $api20 = "RegOpenKeyExA" ascii wide fullword
        $api21 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and (not $api21)
}

rule APIARY_maniriho_2023_Delta_d2_0150 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CopyFileA" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetFileAttributesW" ascii wide fullword
        $api4 = "GetFileSize" ascii wide fullword
        $api5 = "GetFileType" ascii wide fullword
        $api6 = "GetSystemDirectoryA" ascii wide fullword
        $api7 = "NtAllocateVirtualMemory" ascii wide fullword
        $api8 = "NtClose" ascii wide fullword
        $api9 = "NtCreateFile" ascii wide fullword
        $api10 = "NtCreateMutant" ascii wide fullword
        $api11 = "NtFreeVirtualMemory" ascii wide fullword
        $api12 = "NtProtectVirtualMemory" ascii wide fullword
        $api13 = "NtQueryDirectoryFile" ascii wide fullword
        $api14 = "NtQueryValueKey" ascii wide fullword
        $api15 = "NtReadFile" ascii wide fullword
        $api16 = "NtSetValueKey" ascii wide fullword
        $api17 = "NtWriteFile" ascii wide fullword
        $api18 = "RegOpenKeyExA" ascii wide fullword
        $api19 = "RegQueryValueExA" ascii wide fullword
        $api20 = "SetFilePointer" ascii wide fullword
        $api21 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and (not $api21)
}

rule APIARY_maniriho_2023_Delta_d2_0151 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateActCtxW" ascii wide fullword
        $api2 = "CreateDirectoryW" ascii wide fullword
        $api3 = "CreateThread" ascii wide fullword
        $api4 = "GetFileAttributesW" ascii wide fullword
        $api5 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api6 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api7 = "IsDebuggerPresent" ascii wide fullword
        $api8 = "LdrGetDllHandle" ascii wide fullword
        $api9 = "NtAllocateVirtualMemory" ascii wide fullword
        $api10 = "NtClose" ascii wide fullword
        $api11 = "NtCreateFile" ascii wide fullword
        $api12 = "NtFreeVirtualMemory" ascii wide fullword
        $api13 = "NtOpenKey" ascii wide fullword
        $api14 = "NtQueryValueKey" ascii wide fullword
        $api15 = "NtReadFile" ascii wide fullword
        $api16 = "NtWriteFile" ascii wide fullword
        $api17 = "SHGetFolderPathW" ascii wide fullword
        $api18 = "SetFileAttributesW" ascii wide fullword
        $api19 = "SetFilePointer" ascii wide fullword
        $api20 = "SetFileTime" ascii wide fullword
        $api21 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and (not $api21)
}

rule APIARY_maniriho_2023_Delta_d2_0152 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "GetFileSize" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "NtAllocateVirtualMemory" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtDeviceIoControlFile" ascii wide fullword
        $api7 = "NtDuplicateObject" ascii wide fullword
        $api8 = "NtFreeVirtualMemory" ascii wide fullword
        $api9 = "NtOpenFile" ascii wide fullword
        $api10 = "NtQueryInformationFile" ascii wide fullword
        $api11 = "NtReadFile" ascii wide fullword
        $api12 = "NtWriteFile" ascii wide fullword
        $api13 = "RegCreateKeyExA" ascii wide fullword
        $api14 = "RegCreateKeyExW" ascii wide fullword
        $api15 = "RegOpenKeyExA" ascii wide fullword
        $api16 = "RegQueryValueExA" ascii wide fullword
        $api17 = "RegSetValueExA" ascii wide fullword
        $api18 = "WSAStartup" ascii wide fullword
        $api19 = "setsockopt" ascii wide fullword
        $api20 = "socket" ascii wide fullword
        $api21 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and (not $api21)
}

rule APIARY_maniriho_2023_Delta_d2_0153 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetAdaptersAddresses" ascii wide fullword
        $api1 = "GetBestInterfaceEx" ascii wide fullword
        $api2 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api3 = "GlobalMemoryStatusEx" ascii wide fullword
        $api4 = "LdrGetDllHandle" ascii wide fullword
        $api5 = "NtAllocateVirtualMemory" ascii wide fullword
        $api6 = "NtClose" ascii wide fullword
        $api7 = "NtDeviceIoControlFile" ascii wide fullword
        $api8 = "NtDuplicateObject" ascii wide fullword
        $api9 = "NtFreeVirtualMemory" ascii wide fullword
        $api10 = "NtOpenKey" ascii wide fullword
        $api11 = "NtQueryValueKey" ascii wide fullword
        $api12 = "NtResumeThread" ascii wide fullword
        $api13 = "NtWriteFile" ascii wide fullword
        $api14 = "RegCreateKeyExW" ascii wide fullword
        $api15 = "RegOpenKeyExA" ascii wide fullword
        $api16 = "RegQueryValueExA" ascii wide fullword
        $api17 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api18 = "WSAStartup" ascii wide fullword
        $api19 = "closesocket" ascii wide fullword
        $api20 = "socket" ascii wide fullword
        $api21 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and (not $api21)
}

rule APIARY_maniriho_2023_Delta_d2_0154 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "GetFileType" ascii wide fullword
        $api1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api2 = "GlobalMemoryStatusEx" ascii wide fullword
        $api3 = "LdrGetDllHandle" ascii wide fullword
        $api4 = "NtClose" ascii wide fullword
        $api5 = "NtDeviceIoControlFile" ascii wide fullword
        $api6 = "NtDuplicateObject" ascii wide fullword
        $api7 = "NtOpenFile" ascii wide fullword
        $api8 = "NtOpenKey" ascii wide fullword
        $api9 = "NtOpenKeyEx" ascii wide fullword
        $api10 = "NtOpenSection" ascii wide fullword
        $api11 = "NtProtectVirtualMemory" ascii wide fullword
        $api12 = "NtQueryValueKey" ascii wide fullword
        $api13 = "NtResumeThread" ascii wide fullword
        $api14 = "NtSetInformationFile" ascii wide fullword
        $api15 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api16 = "WSAStartup" ascii wide fullword
        $api17 = "WriteConsoleA" ascii wide fullword
        $api18 = "bind" ascii wide fullword
        $api19 = "getsockname" ascii wide fullword
        $api20 = "setsockopt" ascii wide fullword
        $api21 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and (not $api21)
}

rule APIARY_maniriho_2023_Delta_d2_0155 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "GetFileSize" ascii wide fullword
        $api2 = "GetNativeSystemInfo" ascii wide fullword
        $api3 = "GetSystemDirectoryA" ascii wide fullword
        $api4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api5 = "GetTempPathW" ascii wide fullword
        $api6 = "LdrGetDllHandle" ascii wide fullword
        $api7 = "NtAllocateVirtualMemory" ascii wide fullword
        $api8 = "NtClose" ascii wide fullword
        $api9 = "NtCreateFile" ascii wide fullword
        $api10 = "NtCreateMutant" ascii wide fullword
        $api11 = "NtDelayExecution" ascii wide fullword
        $api12 = "NtOpenDirectoryObject" ascii wide fullword
        $api13 = "NtProtectVirtualMemory" ascii wide fullword
        $api14 = "NtReadFile" ascii wide fullword
        $api15 = "RegCreateKeyExA" ascii wide fullword
        $api16 = "RegOpenKeyExA" ascii wide fullword
        $api17 = "RegSetValueExA" ascii wide fullword
        $api18 = "SetErrorMode" ascii wide fullword
        $api19 = "WSAStartup" ascii wide fullword
        $api20 = "__exception__" ascii wide fullword
        $api21 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and (not $api21)
}

rule APIARY_maniriho_2023_Delta_d2_0156 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoInitializeSecurity" ascii wide fullword
        $api3 = "CoUninitialize" ascii wide fullword
        $api4 = "CreateDirectoryW" ascii wide fullword
        $api5 = "DrawTextExW" ascii wide fullword
        $api6 = "FindResourceExW" ascii wide fullword
        $api7 = "GetFileSize" ascii wide fullword
        $api8 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api9 = "IsDebuggerPresent" ascii wide fullword
        $api10 = "LdrGetDllHandle" ascii wide fullword
        $api11 = "NtAllocateVirtualMemory" ascii wide fullword
        $api12 = "NtClose" ascii wide fullword
        $api13 = "NtCreateFile" ascii wide fullword
        $api14 = "NtFreeVirtualMemory" ascii wide fullword
        $api15 = "NtOpenDirectoryObject" ascii wide fullword
        $api16 = "NtOpenKey" ascii wide fullword
        $api17 = "NtQueryValueKey" ascii wide fullword
        $api18 = "NtReadFile" ascii wide fullword
        $api19 = "NtWriteFile" ascii wide fullword
        $api20 = "RegOpenKeyExA" ascii wide fullword
        $api21 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api22 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and (not $api22)
}

rule APIARY_maniriho_2023_Delta_d2_0157 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api5 = "LdrGetDllHandle" ascii wide fullword
        $api6 = "NtAllocateVirtualMemory" ascii wide fullword
        $api7 = "NtClose" ascii wide fullword
        $api8 = "NtCreateFile" ascii wide fullword
        $api9 = "NtCreateMutant" ascii wide fullword
        $api10 = "NtFreeVirtualMemory" ascii wide fullword
        $api11 = "NtOpenDirectoryObject" ascii wide fullword
        $api12 = "NtOpenKey" ascii wide fullword
        $api13 = "NtProtectVirtualMemory" ascii wide fullword
        $api14 = "NtQueryDirectoryFile" ascii wide fullword
        $api15 = "NtQueryValueKey" ascii wide fullword
        $api16 = "NtReadFile" ascii wide fullword
        $api17 = "NtWriteFile" ascii wide fullword
        $api18 = "RegCreateKeyExW" ascii wide fullword
        $api19 = "RegSetValueExW" ascii wide fullword
        $api20 = "SetFilePointer" ascii wide fullword
        $api21 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api22 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and (not $api22)
}

rule APIARY_maniriho_2023_Delta_d2_0158 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "CreateThread" ascii wide fullword
        $api3 = "GetFileAttributesW" ascii wide fullword
        $api4 = "GetFileSize" ascii wide fullword
        $api5 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api6 = "GetFileVersionInfoW" ascii wide fullword
        $api7 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api8 = "GetTempPathW" ascii wide fullword
        $api9 = "LdrGetDllHandle" ascii wide fullword
        $api10 = "MessageBoxTimeoutW" ascii wide fullword
        $api11 = "NtAllocateVirtualMemory" ascii wide fullword
        $api12 = "NtClose" ascii wide fullword
        $api13 = "NtCreateFile" ascii wide fullword
        $api14 = "NtFreeVirtualMemory" ascii wide fullword
        $api15 = "NtOpenKey" ascii wide fullword
        $api16 = "NtQueryValueKey" ascii wide fullword
        $api17 = "NtReadFile" ascii wide fullword
        $api18 = "SHGetFolderPathW" ascii wide fullword
        $api19 = "SetErrorMode" ascii wide fullword
        $api20 = "SetFilePointer" ascii wide fullword
        $api21 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api22 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and (not $api22)
}

rule APIARY_maniriho_2023_Delta_d2_0159 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateActCtxW" ascii wide fullword
        $api2 = "DrawTextExW" ascii wide fullword
        $api3 = "EnumWindows" ascii wide fullword
        $api4 = "FindFirstFileExW" ascii wide fullword
        $api5 = "FindResourceExW" ascii wide fullword
        $api6 = "FindResourceW" ascii wide fullword
        $api7 = "FindWindowW" ascii wide fullword
        $api8 = "GetForegroundWindow" ascii wide fullword
        $api9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api10 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api11 = "LdrGetDllHandle" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtFreeVirtualMemory" ascii wide fullword
        $api16 = "NtOpenKey" ascii wide fullword
        $api17 = "NtOpenMutant" ascii wide fullword
        $api18 = "NtOpenSection" ascii wide fullword
        $api19 = "NtQueryValueKey" ascii wide fullword
        $api20 = "OleInitialize" ascii wide fullword
        $api21 = "SetErrorMode" ascii wide fullword
        $api22 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api23 = "GetKeyState" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and (not $api23)
}

rule APIARY_maniriho_2023_Delta_d2_0160 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api5 = "LdrGetDllHandle" ascii wide fullword
        $api6 = "NtAllocateVirtualMemory" ascii wide fullword
        $api7 = "NtClose" ascii wide fullword
        $api8 = "NtCreateFile" ascii wide fullword
        $api9 = "NtCreateMutant" ascii wide fullword
        $api10 = "NtDuplicateObject" ascii wide fullword
        $api11 = "NtFreeVirtualMemory" ascii wide fullword
        $api12 = "NtOpenDirectoryObject" ascii wide fullword
        $api13 = "NtOpenKey" ascii wide fullword
        $api14 = "NtQueryDirectoryFile" ascii wide fullword
        $api15 = "NtQueryValueKey" ascii wide fullword
        $api16 = "NtReadFile" ascii wide fullword
        $api17 = "NtResumeThread" ascii wide fullword
        $api18 = "NtWriteFile" ascii wide fullword
        $api19 = "RegCreateKeyExW" ascii wide fullword
        $api20 = "RegSetValueExW" ascii wide fullword
        $api21 = "SetFilePointer" ascii wide fullword
        $api22 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api23 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and (not $api23)
}

rule APIARY_maniriho_2023_Delta_d2_0161 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "FindResourceExW" ascii wide fullword
        $api4 = "FindResourceW" ascii wide fullword
        $api5 = "GetFileAttributesW" ascii wide fullword
        $api6 = "GetFileSize" ascii wide fullword
        $api7 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api8 = "GetTempPathW" ascii wide fullword
        $api9 = "LdrGetDllHandle" ascii wide fullword
        $api10 = "NtAllocateVirtualMemory" ascii wide fullword
        $api11 = "NtClose" ascii wide fullword
        $api12 = "NtCreateFile" ascii wide fullword
        $api13 = "NtDelayExecution" ascii wide fullword
        $api14 = "NtDuplicateObject" ascii wide fullword
        $api15 = "NtFreeVirtualMemory" ascii wide fullword
        $api16 = "NtOpenKey" ascii wide fullword
        $api17 = "NtQueryValueKey" ascii wide fullword
        $api18 = "NtReadFile" ascii wide fullword
        $api19 = "NtResumeThread" ascii wide fullword
        $api20 = "NtWriteFile" ascii wide fullword
        $api21 = "SetErrorMode" ascii wide fullword
        $api22 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api23 = "__exception__" ascii wide fullword
        $api24 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and (not $api24)
}

rule APIARY_maniriho_2023_Delta_d2_0162 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoInitializeSecurity" ascii wide fullword
        $api3 = "CoUninitialize" ascii wide fullword
        $api4 = "CreateDirectoryW" ascii wide fullword
        $api5 = "DrawTextExW" ascii wide fullword
        $api6 = "FindResourceExA" ascii wide fullword
        $api7 = "FindResourceExW" ascii wide fullword
        $api8 = "GetFileSize" ascii wide fullword
        $api9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api10 = "IsDebuggerPresent" ascii wide fullword
        $api11 = "LdrGetDllHandle" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtFreeVirtualMemory" ascii wide fullword
        $api16 = "NtOpenKey" ascii wide fullword
        $api17 = "NtProtectVirtualMemory" ascii wide fullword
        $api18 = "NtQueryValueKey" ascii wide fullword
        $api19 = "NtReadFile" ascii wide fullword
        $api20 = "NtWriteFile" ascii wide fullword
        $api21 = "RegOpenKeyExA" ascii wide fullword
        $api22 = "SHGetFolderPathW" ascii wide fullword
        $api23 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api24 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and (not $api24)
}

rule APIARY_maniriho_2023_Delta_d2_0163 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "DrawTextExW" ascii wide fullword
        $api3 = "FindResourceExW" ascii wide fullword
        $api4 = "FindResourceW" ascii wide fullword
        $api5 = "GetFileSize" ascii wide fullword
        $api6 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api7 = "GetFileVersionInfoW" ascii wide fullword
        $api8 = "GetForegroundWindow" ascii wide fullword
        $api9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api10 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api11 = "IsDebuggerPresent" ascii wide fullword
        $api12 = "LdrGetDllHandle" ascii wide fullword
        $api13 = "NtAllocateVirtualMemory" ascii wide fullword
        $api14 = "NtClose" ascii wide fullword
        $api15 = "NtCreateFile" ascii wide fullword
        $api16 = "NtFreeVirtualMemory" ascii wide fullword
        $api17 = "NtOpenDirectoryObject" ascii wide fullword
        $api18 = "NtOpenKey" ascii wide fullword
        $api19 = "NtOpenMutant" ascii wide fullword
        $api20 = "NtQueryInformationFile" ascii wide fullword
        $api21 = "NtQueryValueKey" ascii wide fullword
        $api22 = "RegCreateKeyExW" ascii wide fullword
        $api23 = "RegSetValueExW" ascii wide fullword
        $api24 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and (not $api24)
}

rule APIARY_maniriho_2023_Delta_d2_0164 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoUninitialize" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "FindResourceA" ascii wide fullword
        $api3 = "GetFileAttributesW" ascii wide fullword
        $api4 = "GetFileSize" ascii wide fullword
        $api5 = "GetSystemDirectoryA" ascii wide fullword
        $api6 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api7 = "LdrGetDllHandle" ascii wide fullword
        $api8 = "MessageBoxTimeoutW" ascii wide fullword
        $api9 = "NtAllocateVirtualMemory" ascii wide fullword
        $api10 = "NtClose" ascii wide fullword
        $api11 = "NtCreateFile" ascii wide fullword
        $api12 = "NtCreateMutant" ascii wide fullword
        $api13 = "NtDuplicateObject" ascii wide fullword
        $api14 = "NtFreeVirtualMemory" ascii wide fullword
        $api15 = "NtOpenFile" ascii wide fullword
        $api16 = "NtOpenKey" ascii wide fullword
        $api17 = "NtOpenKeyEx" ascii wide fullword
        $api18 = "NtQueryDirectoryFile" ascii wide fullword
        $api19 = "NtQueryInformationFile" ascii wide fullword
        $api20 = "NtQueryValueKey" ascii wide fullword
        $api21 = "NtReadFile" ascii wide fullword
        $api22 = "SetErrorMode" ascii wide fullword
        $api23 = "SetFilePointer" ascii wide fullword
        $api24 = "UuidCreate" ascii wide fullword
        $api25 = "NtOpenSection" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and (not $api25)
}

rule APIARY_maniriho_2023_Delta_d2_0165 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $api3 = "DrawTextExW" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "FindResourceW" ascii wide fullword
        $api6 = "GetFileAttributesW" ascii wide fullword
        $api7 = "GetFileType" ascii wide fullword
        $api8 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api9 = "GetTempPathW" ascii wide fullword
        $api10 = "LdrGetDllHandle" ascii wide fullword
        $api11 = "LoadStringA" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtDelayExecution" ascii wide fullword
        $api16 = "NtFreeVirtualMemory" ascii wide fullword
        $api17 = "NtOpenKey" ascii wide fullword
        $api18 = "NtQueryValueKey" ascii wide fullword
        $api19 = "NtResumeThread" ascii wide fullword
        $api20 = "NtWriteFile" ascii wide fullword
        $api21 = "Process32FirstW" ascii wide fullword
        $api22 = "Process32NextW" ascii wide fullword
        $api23 = "RegOpenKeyExA" ascii wide fullword
        $api24 = "SetFilePointer" ascii wide fullword
        $api25 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and (not $api25)
}

rule APIARY_maniriho_2023_Delta_d2_0166 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateActCtxW" ascii wide fullword
        $api2 = "CreateThread" ascii wide fullword
        $api3 = "DrawTextExW" ascii wide fullword
        $api4 = "FindFirstFileExW" ascii wide fullword
        $api5 = "FindResourceExW" ascii wide fullword
        $api6 = "FindResourceW" ascii wide fullword
        $api7 = "FindWindowW" ascii wide fullword
        $api8 = "GetAsyncKeyState" ascii wide fullword
        $api9 = "GetForegroundWindow" ascii wide fullword
        $api10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api12 = "LdrGetDllHandle" ascii wide fullword
        $api13 = "NtAllocateVirtualMemory" ascii wide fullword
        $api14 = "NtClose" ascii wide fullword
        $api15 = "NtCreateFile" ascii wide fullword
        $api16 = "NtCreateMutant" ascii wide fullword
        $api17 = "NtFreeVirtualMemory" ascii wide fullword
        $api18 = "NtOpenKey" ascii wide fullword
        $api19 = "NtOpenMutant" ascii wide fullword
        $api20 = "NtOpenSection" ascii wide fullword
        $api21 = "NtQueryValueKey" ascii wide fullword
        $api22 = "OleInitialize" ascii wide fullword
        $api23 = "SetErrorMode" ascii wide fullword
        $api24 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api25 = "SetWindowsHookExW" ascii wide fullword
        $api26 = "GetKeyState" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and (not $api26)
}

rule APIARY_maniriho_2023_Delta_d2_0167 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateActCtxW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "FindResourceA" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetCursorPos" ascii wide fullword
        $api6 = "GetFileSize" ascii wide fullword
        $api7 = "GetFileType" ascii wide fullword
        $api8 = "GetForegroundWindow" ascii wide fullword
        $api9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api10 = "LdrGetDllHandle" ascii wide fullword
        $api11 = "NtAllocateVirtualMemory" ascii wide fullword
        $api12 = "NtClose" ascii wide fullword
        $api13 = "NtCreateFile" ascii wide fullword
        $api14 = "NtFreeVirtualMemory" ascii wide fullword
        $api15 = "NtOpenKey" ascii wide fullword
        $api16 = "NtOpenMutant" ascii wide fullword
        $api17 = "NtQueryValueKey" ascii wide fullword
        $api18 = "NtReadFile" ascii wide fullword
        $api19 = "NtWriteFile" ascii wide fullword
        $api20 = "RegOpenKeyExA" ascii wide fullword
        $api21 = "SHGetFolderPathW" ascii wide fullword
        $api22 = "SetErrorMode" ascii wide fullword
        $api23 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api24 = "SetWindowsHookExA" ascii wide fullword
        $api25 = "__exception__" ascii wide fullword
        $api26 = "NtOpenSection" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and (not $api26)
}

rule APIARY_maniriho_2023_Delta_d2_0168 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "DrawTextExA" ascii wide fullword
        $api3 = "DrawTextExW" ascii wide fullword
        $api4 = "FindResourceA" ascii wide fullword
        $api5 = "FindResourceExW" ascii wide fullword
        $api6 = "GetCursorPos" ascii wide fullword
        $api7 = "GetFileType" ascii wide fullword
        $api8 = "GetForegroundWindow" ascii wide fullword
        $api9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api10 = "LdrGetDllHandle" ascii wide fullword
        $api11 = "LoadStringA" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtFreeVirtualMemory" ascii wide fullword
        $api16 = "NtOpenFile" ascii wide fullword
        $api17 = "NtOpenKey" ascii wide fullword
        $api18 = "NtOpenMutant" ascii wide fullword
        $api19 = "NtQueryInformationFile" ascii wide fullword
        $api20 = "NtQueryValueKey" ascii wide fullword
        $api21 = "NtReadFile" ascii wide fullword
        $api22 = "NtResumeThread" ascii wide fullword
        $api23 = "SetErrorMode" ascii wide fullword
        $api24 = "SetFilePointer" ascii wide fullword
        $api25 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api26 = "SetWindowsHookExA" ascii wide fullword
        $api27 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and (not $api27)
}

rule APIARY_maniriho_2023_Delta_d2_0169 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CopyFileA" ascii wide fullword
        $api2 = "CreateActCtxW" ascii wide fullword
        $api3 = "CreateProcessInternalW" ascii wide fullword
        $api4 = "DeleteFileW" ascii wide fullword
        $api5 = "DrawTextExW" ascii wide fullword
        $api6 = "FindResourceExA" ascii wide fullword
        $api7 = "FindResourceExW" ascii wide fullword
        $api8 = "FindResourceW" ascii wide fullword
        $api9 = "GetFileAttributesW" ascii wide fullword
        $api10 = "GetKeyState" ascii wide fullword
        $api11 = "GetNativeSystemInfo" ascii wide fullword
        $api12 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api13 = "LdrGetDllHandle" ascii wide fullword
        $api14 = "NtAllocateVirtualMemory" ascii wide fullword
        $api15 = "NtClose" ascii wide fullword
        $api16 = "NtCreateFile" ascii wide fullword
        $api17 = "NtFreeVirtualMemory" ascii wide fullword
        $api18 = "NtOpenKey" ascii wide fullword
        $api19 = "NtOpenMutant" ascii wide fullword
        $api20 = "NtOpenSection" ascii wide fullword
        $api21 = "NtProtectVirtualMemory" ascii wide fullword
        $api22 = "NtQueryValueKey" ascii wide fullword
        $api23 = "NtReadFile" ascii wide fullword
        $api24 = "NtWriteFile" ascii wide fullword
        $api25 = "RegOpenKeyExA" ascii wide fullword
        $api26 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api27 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and (not $api27)
}

rule APIARY_maniriho_2023_Delta_d2_0170 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "CreateActCtxW" ascii wide fullword
        $api3 = "DrawTextExW" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetFileType" ascii wide fullword
        $api6 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api7 = "GetFileVersionInfoW" ascii wide fullword
        $api8 = "GetForegroundWindow" ascii wide fullword
        $api9 = "GetNativeSystemInfo" ascii wide fullword
        $api10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api12 = "IsDebuggerPresent" ascii wide fullword
        $api13 = "LdrGetDllHandle" ascii wide fullword
        $api14 = "NtAllocateVirtualMemory" ascii wide fullword
        $api15 = "NtClose" ascii wide fullword
        $api16 = "NtCreateFile" ascii wide fullword
        $api17 = "NtFreeVirtualMemory" ascii wide fullword
        $api18 = "NtOpenKey" ascii wide fullword
        $api19 = "NtOpenMutant" ascii wide fullword
        $api20 = "NtOpenSection" ascii wide fullword
        $api21 = "NtQueryValueKey" ascii wide fullword
        $api22 = "NtReadFile" ascii wide fullword
        $api23 = "RegEnumValueW" ascii wide fullword
        $api24 = "RegQueryInfoKeyW" ascii wide fullword
        $api25 = "RegQueryValueExA" ascii wide fullword
        $api26 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api27 = "NtProtectVirtualMemory" ascii wide fullword
        $api28 = "SHGetFolderPathW" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and (not $api27) and (not $api28)
}

rule APIARY_maniriho_2023_Delta_d2_0171 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "DeleteFileW" ascii wide fullword
        $api4 = "FindFirstFileExW" ascii wide fullword
        $api5 = "FindResourceW" ascii wide fullword
        $api6 = "GetFileAttributesW" ascii wide fullword
        $api7 = "GetFileType" ascii wide fullword
        $api8 = "GetNativeSystemInfo" ascii wide fullword
        $api9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api10 = "GetTempPathW" ascii wide fullword
        $api11 = "LdrGetDllHandle" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtCreateMutant" ascii wide fullword
        $api16 = "NtDelayExecution" ascii wide fullword
        $api17 = "NtFreeVirtualMemory" ascii wide fullword
        $api18 = "NtOpenFile" ascii wide fullword
        $api19 = "NtOpenKey" ascii wide fullword
        $api20 = "NtOpenKeyEx" ascii wide fullword
        $api21 = "NtQueryDirectoryFile" ascii wide fullword
        $api22 = "NtQueryInformationFile" ascii wide fullword
        $api23 = "NtQueryValueKey" ascii wide fullword
        $api24 = "NtReadFile" ascii wide fullword
        $api25 = "NtWriteFile" ascii wide fullword
        $api26 = "SetErrorMode" ascii wide fullword
        $api27 = "SetFilePointer" ascii wide fullword
        $api28 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api29 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and (not $api29)
}

rule APIARY_maniriho_2023_Delta_d2_0172 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "FindResourceExW" ascii wide fullword
        $api2 = "GetAddrInfoW" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api5 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api6 = "GlobalMemoryStatusEx" ascii wide fullword
        $api7 = "LdrGetDllHandle" ascii wide fullword
        $api8 = "NtAllocateVirtualMemory" ascii wide fullword
        $api9 = "NtClose" ascii wide fullword
        $api10 = "NtCreateFile" ascii wide fullword
        $api11 = "NtDelayExecution" ascii wide fullword
        $api12 = "NtDeviceIoControlFile" ascii wide fullword
        $api13 = "NtDuplicateObject" ascii wide fullword
        $api14 = "NtFreeVirtualMemory" ascii wide fullword
        $api15 = "NtOpenKey" ascii wide fullword
        $api16 = "NtQueryValueKey" ascii wide fullword
        $api17 = "NtReadFile" ascii wide fullword
        $api18 = "NtResumeThread" ascii wide fullword
        $api19 = "NtSetInformationFile" ascii wide fullword
        $api20 = "RegCreateKeyExW" ascii wide fullword
        $api21 = "RegEnumValueW" ascii wide fullword
        $api22 = "RegOpenKeyExA" ascii wide fullword
        $api23 = "RegQueryValueExA" ascii wide fullword
        $api24 = "WSAStartup" ascii wide fullword
        $api25 = "bind" ascii wide fullword
        $api26 = "closesocket" ascii wide fullword
        $api27 = "getsockname" ascii wide fullword
        $api28 = "setsockopt" ascii wide fullword
        $api29 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and (not $api29)
}

rule APIARY_maniriho_2023_Delta_d2_0173 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "DrawTextExW" ascii wide fullword
        $api2 = "FindResourceA" ascii wide fullword
        $api3 = "FindResourceExW" ascii wide fullword
        $api4 = "GetCursorPos" ascii wide fullword
        $api5 = "GetFileAttributesW" ascii wide fullword
        $api6 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api7 = "GetFileVersionInfoW" ascii wide fullword
        $api8 = "GetSystemDirectoryA" ascii wide fullword
        $api9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api10 = "LdrGetDllHandle" ascii wide fullword
        $api11 = "LoadStringA" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtCreateMutant" ascii wide fullword
        $api16 = "NtDelayExecution" ascii wide fullword
        $api17 = "NtFreeVirtualMemory" ascii wide fullword
        $api18 = "NtOpenKey" ascii wide fullword
        $api19 = "NtQueryValueKey" ascii wide fullword
        $api20 = "NtReadFile" ascii wide fullword
        $api21 = "NtWriteFile" ascii wide fullword
        $api22 = "OleInitialize" ascii wide fullword
        $api23 = "RegCreateKeyExA" ascii wide fullword
        $api24 = "RegOpenKeyExA" ascii wide fullword
        $api25 = "RegQueryValueExA" ascii wide fullword
        $api26 = "RegSetValueExA" ascii wide fullword
        $api27 = "SetErrorMode" ascii wide fullword
        $api28 = "SetFilePointer" ascii wide fullword
        $api29 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and (not $api29)
}

rule APIARY_maniriho_2023_Delta_d2_0174 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "DrawTextExW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "FindResourceA" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetFileSize" ascii wide fullword
        $api6 = "GetFileType" ascii wide fullword
        $api7 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api8 = "LdrGetDllHandle" ascii wide fullword
        $api9 = "LoadStringA" ascii wide fullword
        $api10 = "NtAllocateVirtualMemory" ascii wide fullword
        $api11 = "NtClose" ascii wide fullword
        $api12 = "NtCreateFile" ascii wide fullword
        $api13 = "NtCreateMutant" ascii wide fullword
        $api14 = "NtDuplicateObject" ascii wide fullword
        $api15 = "NtFreeVirtualMemory" ascii wide fullword
        $api16 = "NtOpenFile" ascii wide fullword
        $api17 = "NtOpenKey" ascii wide fullword
        $api18 = "NtQueryDirectoryFile" ascii wide fullword
        $api19 = "NtQueryValueKey" ascii wide fullword
        $api20 = "NtReadFile" ascii wide fullword
        $api21 = "NtResumeThread" ascii wide fullword
        $api22 = "NtWriteFile" ascii wide fullword
        $api23 = "RegCreateKeyExA" ascii wide fullword
        $api24 = "RegOpenKeyExA" ascii wide fullword
        $api25 = "RegQueryValueExA" ascii wide fullword
        $api26 = "RegSetValueExA" ascii wide fullword
        $api27 = "SetFilePointer" ascii wide fullword
        $api28 = "__exception__" ascii wide fullword
        $api29 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and (not $api29)
}

rule APIARY_maniriho_2023_Delta_d2_0175 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CreateDirectoryW" ascii wide fullword
        $api3 = "CreateProcessInternalW" ascii wide fullword
        $api4 = "GetFileAttributesW" ascii wide fullword
        $api5 = "GetFileType" ascii wide fullword
        $api6 = "GetNativeSystemInfo" ascii wide fullword
        $api7 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api8 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api9 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api10 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api11 = "GlobalMemoryStatusEx" ascii wide fullword
        $api12 = "LdrGetDllHandle" ascii wide fullword
        $api13 = "NtAllocateVirtualMemory" ascii wide fullword
        $api14 = "NtClose" ascii wide fullword
        $api15 = "NtCreateFile" ascii wide fullword
        $api16 = "NtCreateMutant" ascii wide fullword
        $api17 = "NtDuplicateObject" ascii wide fullword
        $api18 = "NtFreeVirtualMemory" ascii wide fullword
        $api19 = "NtOpenDirectoryObject" ascii wide fullword
        $api20 = "NtOpenFile" ascii wide fullword
        $api21 = "NtOpenKey" ascii wide fullword
        $api22 = "NtOpenKeyEx" ascii wide fullword
        $api23 = "NtOpenSection" ascii wide fullword
        $api24 = "NtProtectVirtualMemory" ascii wide fullword
        $api25 = "NtQueryDirectoryFile" ascii wide fullword
        $api26 = "NtQueryValueKey" ascii wide fullword
        $api27 = "NtReadFile" ascii wide fullword
        $api28 = "NtReadVirtualMemory" ascii wide fullword
        $api29 = "SetErrorMode" ascii wide fullword
        $api30 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api31 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and (not $api31)
}

rule APIARY_maniriho_2023_Delta_d2_0176 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "FindResourceW" ascii wide fullword
        $api4 = "GetFileAttributesW" ascii wide fullword
        $api5 = "GetFileSize" ascii wide fullword
        $api6 = "GetNativeSystemInfo" ascii wide fullword
        $api7 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api8 = "GetTempPathW" ascii wide fullword
        $api9 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api10 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api11 = "GlobalMemoryStatusEx" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtCreateMutant" ascii wide fullword
        $api16 = "NtDuplicateObject" ascii wide fullword
        $api17 = "NtFreeVirtualMemory" ascii wide fullword
        $api18 = "NtOpenFile" ascii wide fullword
        $api19 = "NtOpenKey" ascii wide fullword
        $api20 = "NtQueryDirectoryFile" ascii wide fullword
        $api21 = "NtQueryValueKey" ascii wide fullword
        $api22 = "NtReadFile" ascii wide fullword
        $api23 = "NtWriteFile" ascii wide fullword
        $api24 = "RegOpenKeyExA" ascii wide fullword
        $api25 = "RegQueryValueExA" ascii wide fullword
        $api26 = "RegSetValueExA" ascii wide fullword
        $api27 = "SearchPathW" ascii wide fullword
        $api28 = "SetFilePointer" ascii wide fullword
        $api29 = "SetFileTime" ascii wide fullword
        $api30 = "ShellExecuteExW" ascii wide fullword
        $api31 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and (not $api31)
}

rule APIARY_maniriho_2023_Delta_d2_0177 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "FindResourceExW" ascii wide fullword
        $api3 = "FindResourceW" ascii wide fullword
        $api4 = "GetFileAttributesW" ascii wide fullword
        $api5 = "GetFileSize" ascii wide fullword
        $api6 = "GetFileType" ascii wide fullword
        $api7 = "GetNativeSystemInfo" ascii wide fullword
        $api8 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api10 = "GetTempPathW" ascii wide fullword
        $api11 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api12 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api13 = "LdrGetDllHandle" ascii wide fullword
        $api14 = "NtAllocateVirtualMemory" ascii wide fullword
        $api15 = "NtClose" ascii wide fullword
        $api16 = "NtCreateFile" ascii wide fullword
        $api17 = "NtCreateMutant" ascii wide fullword
        $api18 = "NtDelayExecution" ascii wide fullword
        $api19 = "NtDuplicateObject" ascii wide fullword
        $api20 = "NtFreeVirtualMemory" ascii wide fullword
        $api21 = "NtOpenKey" ascii wide fullword
        $api22 = "NtProtectVirtualMemory" ascii wide fullword
        $api23 = "NtQueryValueKey" ascii wide fullword
        $api24 = "NtReadFile" ascii wide fullword
        $api25 = "NtResumeThread" ascii wide fullword
        $api26 = "NtWriteFile" ascii wide fullword
        $api27 = "RegOpenKeyExA" ascii wide fullword
        $api28 = "SetErrorMode" ascii wide fullword
        $api29 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api30 = "ShellExecuteExW" ascii wide fullword
        $api31 = "__exception__" ascii wide fullword
        $api32 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and (not $api32)
}

rule APIARY_maniriho_2023_Delta_d2_0178 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "CreateThread" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetFileAttributesW" ascii wide fullword
        $api6 = "GetFileSize" ascii wide fullword
        $api7 = "GetNativeSystemInfo" ascii wide fullword
        $api8 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api9 = "GetTempPathW" ascii wide fullword
        $api10 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api11 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api12 = "GlobalMemoryStatusEx" ascii wide fullword
        $api13 = "LdrGetDllHandle" ascii wide fullword
        $api14 = "NtAllocateVirtualMemory" ascii wide fullword
        $api15 = "NtClose" ascii wide fullword
        $api16 = "NtCreateFile" ascii wide fullword
        $api17 = "NtCreateMutant" ascii wide fullword
        $api18 = "NtDelayExecution" ascii wide fullword
        $api19 = "NtDuplicateObject" ascii wide fullword
        $api20 = "NtFreeVirtualMemory" ascii wide fullword
        $api21 = "NtOpenKey" ascii wide fullword
        $api22 = "NtProtectVirtualMemory" ascii wide fullword
        $api23 = "NtQueryValueKey" ascii wide fullword
        $api24 = "NtReadFile" ascii wide fullword
        $api25 = "NtSetValueKey" ascii wide fullword
        $api26 = "NtWriteFile" ascii wide fullword
        $api27 = "RegEnumValueW" ascii wide fullword
        $api28 = "RegOpenKeyExA" ascii wide fullword
        $api29 = "RegQueryValueExA" ascii wide fullword
        $api30 = "SetErrorMode" ascii wide fullword
        $api31 = "SetFileAttributesW" ascii wide fullword
        $api32 = "ShellExecuteExW" ascii wide fullword
        $api33 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and (not $api33)
}

rule APIARY_maniriho_2023_Delta_d2_0179 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "DrawTextExW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetFileSize" ascii wide fullword
        $api6 = "GetNativeSystemInfo" ascii wide fullword
        $api7 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api8 = "GetTempPathW" ascii wide fullword
        $api9 = "IsDebuggerPresent" ascii wide fullword
        $api10 = "LdrGetDllHandle" ascii wide fullword
        $api11 = "LoadStringA" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtCreateMutant" ascii wide fullword
        $api16 = "NtDelayExecution" ascii wide fullword
        $api17 = "NtDuplicateObject" ascii wide fullword
        $api18 = "NtFreeVirtualMemory" ascii wide fullword
        $api19 = "NtOpenFile" ascii wide fullword
        $api20 = "NtProtectVirtualMemory" ascii wide fullword
        $api21 = "NtQueryInformationFile" ascii wide fullword
        $api22 = "NtReadFile" ascii wide fullword
        $api23 = "NtSetInformationFile" ascii wide fullword
        $api24 = "NtWriteFile" ascii wide fullword
        $api25 = "RegOpenKeyExA" ascii wide fullword
        $api26 = "RegQueryValueExA" ascii wide fullword
        $api27 = "RegSetValueExA" ascii wide fullword
        $api28 = "SHGetFolderPathW" ascii wide fullword
        $api29 = "SetErrorMode" ascii wide fullword
        $api30 = "SetFilePointer" ascii wide fullword
        $api31 = "WSAStartup" ascii wide fullword
        $api32 = "closesocket" ascii wide fullword
        $api33 = "socket" ascii wide fullword
        $api34 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and (not $api34)
}

rule APIARY_maniriho_2023_Delta_d2_0180 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateActCtxW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "DrawTextExW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "FindResourceW" ascii wide fullword
        $api6 = "GetFileAttributesW" ascii wide fullword
        $api7 = "GetFileSize" ascii wide fullword
        $api8 = "GetFileType" ascii wide fullword
        $api9 = "GetForegroundWindow" ascii wide fullword
        $api10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api12 = "GetTempPathW" ascii wide fullword
        $api13 = "LdrGetDllHandle" ascii wide fullword
        $api14 = "LoadStringA" ascii wide fullword
        $api15 = "NtAllocateVirtualMemory" ascii wide fullword
        $api16 = "NtClose" ascii wide fullword
        $api17 = "NtCreateFile" ascii wide fullword
        $api18 = "NtDelayExecution" ascii wide fullword
        $api19 = "NtFreeVirtualMemory" ascii wide fullword
        $api20 = "NtOpenKey" ascii wide fullword
        $api21 = "NtOpenSection" ascii wide fullword
        $api22 = "NtProtectVirtualMemory" ascii wide fullword
        $api23 = "NtQueryDirectoryFile" ascii wide fullword
        $api24 = "NtQueryInformationFile" ascii wide fullword
        $api25 = "NtQueryValueKey" ascii wide fullword
        $api26 = "OleInitialize" ascii wide fullword
        $api27 = "RegOpenKeyExA" ascii wide fullword
        $api28 = "SearchPathW" ascii wide fullword
        $api29 = "SetEndOfFile" ascii wide fullword
        $api30 = "SetErrorMode" ascii wide fullword
        $api31 = "SetFilePointer" ascii wide fullword
        $api32 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api33 = "SetWindowsHookExA" ascii wide fullword
        $api34 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and (not $api34)
}

rule APIARY_maniriho_2023_Delta_d2_0181 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CreateActCtxW" ascii wide fullword
        $api2 = "CreateDirectoryW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetFileAttributesW" ascii wide fullword
        $api6 = "GetFileSize" ascii wide fullword
        $api7 = "GetFileType" ascii wide fullword
        $api8 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api9 = "GetTempPathW" ascii wide fullword
        $api10 = "LdrGetDllHandle" ascii wide fullword
        $api11 = "LoadStringA" ascii wide fullword
        $api12 = "NtAllocateVirtualMemory" ascii wide fullword
        $api13 = "NtClose" ascii wide fullword
        $api14 = "NtCreateFile" ascii wide fullword
        $api15 = "NtFreeVirtualMemory" ascii wide fullword
        $api16 = "NtOpenKey" ascii wide fullword
        $api17 = "NtOpenSection" ascii wide fullword
        $api18 = "NtProtectVirtualMemory" ascii wide fullword
        $api19 = "NtQueryDirectoryFile" ascii wide fullword
        $api20 = "NtQueryInformationFile" ascii wide fullword
        $api21 = "NtQueryValueKey" ascii wide fullword
        $api22 = "NtReadFile" ascii wide fullword
        $api23 = "NtWriteFile" ascii wide fullword
        $api24 = "OleInitialize" ascii wide fullword
        $api25 = "RegCreateKeyExA" ascii wide fullword
        $api26 = "RegOpenKeyExA" ascii wide fullword
        $api27 = "RegSetValueExA" ascii wide fullword
        $api28 = "SearchPathW" ascii wide fullword
        $api29 = "SetEndOfFile" ascii wide fullword
        $api30 = "SetErrorMode" ascii wide fullword
        $api31 = "SetFilePointer" ascii wide fullword
        $api32 = "SetFileTime" ascii wide fullword
        $api33 = "SetWindowsHookExA" ascii wide fullword
        $api34 = "__exception__" ascii wide fullword
        $api35 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and (not $api35)
}

rule APIARY_maniriho_2023_Delta_d2_0182 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "CreateActCtxW" ascii wide fullword
        $api3 = "CreateDirectoryW" ascii wide fullword
        $api4 = "CreateProcessInternalW" ascii wide fullword
        $api5 = "DeleteFileW" ascii wide fullword
        $api6 = "FindFirstFileExW" ascii wide fullword
        $api7 = "GetFileAttributesW" ascii wide fullword
        $api8 = "GetFileType" ascii wide fullword
        $api9 = "GetNativeSystemInfo" ascii wide fullword
        $api10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api12 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api13 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api14 = "GlobalMemoryStatusEx" ascii wide fullword
        $api15 = "LdrGetDllHandle" ascii wide fullword
        $api16 = "NtAllocateVirtualMemory" ascii wide fullword
        $api17 = "NtClose" ascii wide fullword
        $api18 = "NtCreateFile" ascii wide fullword
        $api19 = "NtCreateMutant" ascii wide fullword
        $api20 = "NtDuplicateObject" ascii wide fullword
        $api21 = "NtOpenKey" ascii wide fullword
        $api22 = "NtOpenSection" ascii wide fullword
        $api23 = "NtQueryDirectoryFile" ascii wide fullword
        $api24 = "NtQueryValueKey" ascii wide fullword
        $api25 = "NtReadFile" ascii wide fullword
        $api26 = "NtWriteFile" ascii wide fullword
        $api27 = "OleInitialize" ascii wide fullword
        $api28 = "RegOpenKeyExA" ascii wide fullword
        $api29 = "RegQueryValueExA" ascii wide fullword
        $api30 = "RegSetValueExA" ascii wide fullword
        $api31 = "SHGetFolderPathW" ascii wide fullword
        $api32 = "SetFileAttributesW" ascii wide fullword
        $api33 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api34 = "ShellExecuteExW" ascii wide fullword
        $api35 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and (not $api35)
}

rule APIARY_maniriho_2023_Delta_d2_0183 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "CreateActCtxW" ascii wide fullword
        $api3 = "CreateDirectoryW" ascii wide fullword
        $api4 = "CreateProcessInternalW" ascii wide fullword
        $api5 = "CreateThread" ascii wide fullword
        $api6 = "DeleteFileW" ascii wide fullword
        $api7 = "FindFirstFileExW" ascii wide fullword
        $api8 = "FindResourceA" ascii wide fullword
        $api9 = "FindResourceExW" ascii wide fullword
        $api10 = "GetFileAttributesW" ascii wide fullword
        $api11 = "GetFileSize" ascii wide fullword
        $api12 = "GetKeyState" ascii wide fullword
        $api13 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api14 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api15 = "GetTempPathW" ascii wide fullword
        $api16 = "LdrGetDllHandle" ascii wide fullword
        $api17 = "NtAllocateVirtualMemory" ascii wide fullword
        $api18 = "NtClose" ascii wide fullword
        $api19 = "NtCreateFile" ascii wide fullword
        $api20 = "NtDelayExecution" ascii wide fullword
        $api21 = "NtDuplicateObject" ascii wide fullword
        $api22 = "NtFreeVirtualMemory" ascii wide fullword
        $api23 = "NtOpenFile" ascii wide fullword
        $api24 = "NtOpenKey" ascii wide fullword
        $api25 = "NtProtectVirtualMemory" ascii wide fullword
        $api26 = "NtQueryInformationFile" ascii wide fullword
        $api27 = "NtQueryValueKey" ascii wide fullword
        $api28 = "NtReadFile" ascii wide fullword
        $api29 = "NtSetInformationFile" ascii wide fullword
        $api30 = "NtWriteFile" ascii wide fullword
        $api31 = "OleInitialize" ascii wide fullword
        $api32 = "RemoveDirectoryA" ascii wide fullword
        $api33 = "SetEndOfFile" ascii wide fullword
        $api34 = "SetErrorMode" ascii wide fullword
        $api35 = "SetFilePointer" ascii wide fullword
        $api36 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api37 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and (not $api37)
}

rule APIARY_maniriho_2023_Delta_d2_0184 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoUninitialize" ascii wide fullword
        $api3 = "CreateProcessInternalW" ascii wide fullword
        $api4 = "DeleteFileW" ascii wide fullword
        $api5 = "GetAdaptersAddresses" ascii wide fullword
        $api6 = "GetAddrInfoW" ascii wide fullword
        $api7 = "GetBestInterfaceEx" ascii wide fullword
        $api8 = "GetFileSize" ascii wide fullword
        $api9 = "GetNativeSystemInfo" ascii wide fullword
        $api10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api12 = "GetTempPathW" ascii wide fullword
        $api13 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api14 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api15 = "GlobalMemoryStatusEx" ascii wide fullword
        $api16 = "NtAllocateVirtualMemory" ascii wide fullword
        $api17 = "NtClose" ascii wide fullword
        $api18 = "NtCreateFile" ascii wide fullword
        $api19 = "NtCreateMutant" ascii wide fullword
        $api20 = "NtDelayExecution" ascii wide fullword
        $api21 = "NtDeviceIoControlFile" ascii wide fullword
        $api22 = "NtDuplicateObject" ascii wide fullword
        $api23 = "NtFreeVirtualMemory" ascii wide fullword
        $api24 = "NtOpenKey" ascii wide fullword
        $api25 = "NtProtectVirtualMemory" ascii wide fullword
        $api26 = "NtQueryValueKey" ascii wide fullword
        $api27 = "NtReadFile" ascii wide fullword
        $api28 = "NtWriteFile" ascii wide fullword
        $api29 = "RegCreateKeyExW" ascii wide fullword
        $api30 = "RegOpenKeyExA" ascii wide fullword
        $api31 = "RegQueryValueExA" ascii wide fullword
        $api32 = "RegSetValueExW" ascii wide fullword
        $api33 = "ShellExecuteExW" ascii wide fullword
        $api34 = "WSAStartup" ascii wide fullword
        $api35 = "closesocket" ascii wide fullword
        $api36 = "getsockname" ascii wide fullword
        $api37 = "setsockopt" ascii wide fullword
        $api38 = "socket" ascii wide fullword
        $api39 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and (not $api39)
}

rule APIARY_maniriho_2023_Delta_d2_0185 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "CryptExportKey" ascii wide fullword
        $api3 = "GetAdaptersAddresses" ascii wide fullword
        $api4 = "GetBestInterfaceEx" ascii wide fullword
        $api5 = "GetFileAttributesW" ascii wide fullword
        $api6 = "GetFileInformationByHandle" ascii wide fullword
        $api7 = "GetFileSize" ascii wide fullword
        $api8 = "GetFileType" ascii wide fullword
        $api9 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api10 = "GetFileVersionInfoW" ascii wide fullword
        $api11 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api12 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api13 = "GlobalMemoryStatusEx" ascii wide fullword
        $api14 = "IsDebuggerPresent" ascii wide fullword
        $api15 = "LdrGetDllHandle" ascii wide fullword
        $api16 = "NtAllocateVirtualMemory" ascii wide fullword
        $api17 = "NtClose" ascii wide fullword
        $api18 = "NtCreateFile" ascii wide fullword
        $api19 = "NtCreateMutant" ascii wide fullword
        $api20 = "NtDeviceIoControlFile" ascii wide fullword
        $api21 = "NtDuplicateObject" ascii wide fullword
        $api22 = "NtFreeVirtualMemory" ascii wide fullword
        $api23 = "NtOpenDirectoryObject" ascii wide fullword
        $api24 = "NtOpenFile" ascii wide fullword
        $api25 = "NtOpenKey" ascii wide fullword
        $api26 = "NtOpenKeyEx" ascii wide fullword
        $api27 = "NtOpenSection" ascii wide fullword
        $api28 = "NtProtectVirtualMemory" ascii wide fullword
        $api29 = "NtQueryDirectoryFile" ascii wide fullword
        $api30 = "NtQueryValueKey" ascii wide fullword
        $api31 = "NtReadFile" ascii wide fullword
        $api32 = "NtResumeThread" ascii wide fullword
        $api33 = "RegEnumValueW" ascii wide fullword
        $api34 = "RegQueryInfoKeyW" ascii wide fullword
        $api35 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api36 = "SHGetFolderPathW" ascii wide fullword
        $api37 = "SetErrorMode" ascii wide fullword
        $api38 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api39 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and (not $api39)
}

rule APIARY_maniriho_2023_Delta_d2_0186 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "DrawTextExW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindResourceA" ascii wide fullword
        $api5 = "FindResourceExW" ascii wide fullword
        $api6 = "GetCursorPos" ascii wide fullword
        $api7 = "GetFileSize" ascii wide fullword
        $api8 = "GetFileType" ascii wide fullword
        $api9 = "GetForegroundWindow" ascii wide fullword
        $api10 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api11 = "LdrGetDllHandle" ascii wide fullword
        $api12 = "LoadStringA" ascii wide fullword
        $api13 = "NtAllocateVirtualMemory" ascii wide fullword
        $api14 = "NtClose" ascii wide fullword
        $api15 = "NtCreateFile" ascii wide fullword
        $api16 = "NtCreateMutant" ascii wide fullword
        $api17 = "NtDelayExecution" ascii wide fullword
        $api18 = "NtDeviceIoControlFile" ascii wide fullword
        $api19 = "NtDuplicateObject" ascii wide fullword
        $api20 = "NtFreeVirtualMemory" ascii wide fullword
        $api21 = "NtOpenFile" ascii wide fullword
        $api22 = "NtOpenKey" ascii wide fullword
        $api23 = "NtOpenMutant" ascii wide fullword
        $api24 = "NtQueryDirectoryFile" ascii wide fullword
        $api25 = "NtQueryValueKey" ascii wide fullword
        $api26 = "NtReadFile" ascii wide fullword
        $api27 = "NtResumeThread" ascii wide fullword
        $api28 = "NtSetInformationFile" ascii wide fullword
        $api29 = "NtWriteFile" ascii wide fullword
        $api30 = "RegCreateKeyExA" ascii wide fullword
        $api31 = "RegOpenKeyExA" ascii wide fullword
        $api32 = "RegQueryValueExA" ascii wide fullword
        $api33 = "RegSetValueExA" ascii wide fullword
        $api34 = "SetFilePointer" ascii wide fullword
        $api35 = "WSAStartup" ascii wide fullword
        $api36 = "__exception__" ascii wide fullword
        $api37 = "setsockopt" ascii wide fullword
        $api38 = "socket" ascii wide fullword
        $api39 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and (not $api39)
}

rule APIARY_maniriho_2023_Delta_d2_0187 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "CryptExportKey" ascii wide fullword
        $api3 = "GetFileAttributesW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetFileSize" ascii wide fullword
        $api6 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api7 = "GetFileVersionInfoW" ascii wide fullword
        $api8 = "GetNativeSystemInfo" ascii wide fullword
        $api9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api10 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api11 = "GlobalMemoryStatusEx" ascii wide fullword
        $api12 = "IsDebuggerPresent" ascii wide fullword
        $api13 = "LdrGetDllHandle" ascii wide fullword
        $api14 = "NtAllocateVirtualMemory" ascii wide fullword
        $api15 = "NtClose" ascii wide fullword
        $api16 = "NtCreateFile" ascii wide fullword
        $api17 = "NtCreateMutant" ascii wide fullword
        $api18 = "NtDeviceIoControlFile" ascii wide fullword
        $api19 = "NtDuplicateObject" ascii wide fullword
        $api20 = "NtEnumerateKey" ascii wide fullword
        $api21 = "NtFreeVirtualMemory" ascii wide fullword
        $api22 = "NtOpenDirectoryObject" ascii wide fullword
        $api23 = "NtOpenFile" ascii wide fullword
        $api24 = "NtOpenKey" ascii wide fullword
        $api25 = "NtOpenKeyEx" ascii wide fullword
        $api26 = "NtProtectVirtualMemory" ascii wide fullword
        $api27 = "NtQueryDirectoryFile" ascii wide fullword
        $api28 = "NtQueryValueKey" ascii wide fullword
        $api29 = "NtReadFile" ascii wide fullword
        $api30 = "NtResumeThread" ascii wide fullword
        $api31 = "NtSetValueKey" ascii wide fullword
        $api32 = "RegEnumValueW" ascii wide fullword
        $api33 = "RegQueryInfoKeyW" ascii wide fullword
        $api34 = "RegSetValueExW" ascii wide fullword
        $api35 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $api36 = "SHGetFolderPathW" ascii wide fullword
        $api37 = "SetErrorMode" ascii wide fullword
        $api38 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api39 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and (not $api39)
}

rule APIARY_maniriho_2023_Delta_d2_0188 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "DrawTextExW" ascii wide fullword
        $api4 = "FindFirstFileExW" ascii wide fullword
        $api5 = "FindResourceA" ascii wide fullword
        $api6 = "FindResourceExW" ascii wide fullword
        $api7 = "FindResourceW" ascii wide fullword
        $api8 = "GetCursorPos" ascii wide fullword
        $api9 = "GetFileAttributesW" ascii wide fullword
        $api10 = "GetFileSize" ascii wide fullword
        $api11 = "GetNativeSystemInfo" ascii wide fullword
        $api12 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api13 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api14 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api15 = "GlobalMemoryStatusEx" ascii wide fullword
        $api16 = "LdrGetDllHandle" ascii wide fullword
        $api17 = "LoadStringA" ascii wide fullword
        $api18 = "NtAllocateVirtualMemory" ascii wide fullword
        $api19 = "NtClose" ascii wide fullword
        $api20 = "NtCreateFile" ascii wide fullword
        $api21 = "NtCreateMutant" ascii wide fullword
        $api22 = "NtDuplicateObject" ascii wide fullword
        $api23 = "NtFreeVirtualMemory" ascii wide fullword
        $api24 = "NtOpenFile" ascii wide fullword
        $api25 = "NtOpenKey" ascii wide fullword
        $api26 = "NtOpenMutant" ascii wide fullword
        $api27 = "NtQueryDirectoryFile" ascii wide fullword
        $api28 = "NtQueryInformationFile" ascii wide fullword
        $api29 = "NtQueryValueKey" ascii wide fullword
        $api30 = "NtReadFile" ascii wide fullword
        $api31 = "NtSetInformationFile" ascii wide fullword
        $api32 = "NtWriteFile" ascii wide fullword
        $api33 = "RegOpenKeyExA" ascii wide fullword
        $api34 = "RegQueryValueExA" ascii wide fullword
        $api35 = "SearchPathW" ascii wide fullword
        $api36 = "SetEndOfFile" ascii wide fullword
        $api37 = "SetFileAttributesW" ascii wide fullword
        $api38 = "SetFilePointer" ascii wide fullword
        $api39 = "SetFileTime" ascii wide fullword
        $api40 = "__exception__" ascii wide fullword
        $api41 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and (not $api41)
}

rule APIARY_maniriho_2023_Delta_d2_0189 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoUninitialize" ascii wide fullword
        $api3 = "CreateActCtxW" ascii wide fullword
        $api4 = "CreateDirectoryW" ascii wide fullword
        $api5 = "DeleteFileW" ascii wide fullword
        $api6 = "DrawTextExW" ascii wide fullword
        $api7 = "FindFirstFileExW" ascii wide fullword
        $api8 = "FindResourceExW" ascii wide fullword
        $api9 = "GetFileAttributesW" ascii wide fullword
        $api10 = "GetFileSize" ascii wide fullword
        $api11 = "GetForegroundWindow" ascii wide fullword
        $api12 = "GetNativeSystemInfo" ascii wide fullword
        $api13 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api14 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api15 = "GetTempPathW" ascii wide fullword
        $api16 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api17 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api18 = "GlobalMemoryStatusEx" ascii wide fullword
        $api19 = "LdrGetDllHandle" ascii wide fullword
        $api20 = "NtAllocateVirtualMemory" ascii wide fullword
        $api21 = "NtClose" ascii wide fullword
        $api22 = "NtCreateFile" ascii wide fullword
        $api23 = "NtCreateMutant" ascii wide fullword
        $api24 = "NtDuplicateObject" ascii wide fullword
        $api25 = "NtFreeVirtualMemory" ascii wide fullword
        $api26 = "NtOpenFile" ascii wide fullword
        $api27 = "NtOpenKey" ascii wide fullword
        $api28 = "NtOpenMutant" ascii wide fullword
        $api29 = "NtOpenSection" ascii wide fullword
        $api30 = "NtProtectVirtualMemory" ascii wide fullword
        $api31 = "NtQueryDirectoryFile" ascii wide fullword
        $api32 = "NtQueryInformationFile" ascii wide fullword
        $api33 = "NtQueryValueKey" ascii wide fullword
        $api34 = "NtReadFile" ascii wide fullword
        $api35 = "NtWriteFile" ascii wide fullword
        $api36 = "OleInitialize" ascii wide fullword
        $api37 = "RegOpenKeyExA" ascii wide fullword
        $api38 = "RegQueryValueExA" ascii wide fullword
        $api39 = "SetErrorMode" ascii wide fullword
        $api40 = "SetFilePointer" ascii wide fullword
        $api41 = "SetFilePointerEx" ascii wide fullword
        $api42 = "GetKeyState" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and (not $api42)
}

rule APIARY_maniriho_2023_Delta_d2_0190 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "DeleteFileW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetAdaptersAddresses" ascii wide fullword
        $api6 = "GetFileAttributesW" ascii wide fullword
        $api7 = "GetFileType" ascii wide fullword
        $api8 = "GetNativeSystemInfo" ascii wide fullword
        $api9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api10 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api11 = "GetTempPathW" ascii wide fullword
        $api12 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api13 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api14 = "GlobalMemoryStatusEx" ascii wide fullword
        $api15 = "LdrGetDllHandle" ascii wide fullword
        $api16 = "NtAllocateVirtualMemory" ascii wide fullword
        $api17 = "NtClose" ascii wide fullword
        $api18 = "NtCreateFile" ascii wide fullword
        $api19 = "NtCreateMutant" ascii wide fullword
        $api20 = "NtDelayExecution" ascii wide fullword
        $api21 = "NtDeviceIoControlFile" ascii wide fullword
        $api22 = "NtDuplicateObject" ascii wide fullword
        $api23 = "NtFreeVirtualMemory" ascii wide fullword
        $api24 = "NtOpenFile" ascii wide fullword
        $api25 = "NtOpenKey" ascii wide fullword
        $api26 = "NtQueryDirectoryFile" ascii wide fullword
        $api27 = "NtQueryInformationFile" ascii wide fullword
        $api28 = "NtQueryValueKey" ascii wide fullword
        $api29 = "NtReadFile" ascii wide fullword
        $api30 = "NtWriteFile" ascii wide fullword
        $api31 = "RegCreateKeyExW" ascii wide fullword
        $api32 = "RegOpenKeyExA" ascii wide fullword
        $api33 = "RegQueryValueExA" ascii wide fullword
        $api34 = "RegSetValueExW" ascii wide fullword
        $api35 = "SetErrorMode" ascii wide fullword
        $api36 = "SetFilePointer" ascii wide fullword
        $api37 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api38 = "ShellExecuteExW" ascii wide fullword
        $api39 = "WSAStartup" ascii wide fullword
        $api40 = "closesocket" ascii wide fullword
        $api41 = "socket" ascii wide fullword
        $api42 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and (not $api42)
}

rule APIARY_maniriho_2023_Delta_d2_0191 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoUninitialize" ascii wide fullword
        $api3 = "CreateProcessInternalW" ascii wide fullword
        $api4 = "DeleteFileW" ascii wide fullword
        $api5 = "FindResourceExW" ascii wide fullword
        $api6 = "GetAdaptersAddresses" ascii wide fullword
        $api7 = "GetAddrInfoW" ascii wide fullword
        $api8 = "GetBestInterfaceEx" ascii wide fullword
        $api9 = "GetFileAttributesW" ascii wide fullword
        $api10 = "GetFileSize" ascii wide fullword
        $api11 = "GetNativeSystemInfo" ascii wide fullword
        $api12 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api13 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api14 = "GetTempPathW" ascii wide fullword
        $api15 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api16 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api17 = "GlobalMemoryStatusEx" ascii wide fullword
        $api18 = "LdrGetDllHandle" ascii wide fullword
        $api19 = "NtAllocateVirtualMemory" ascii wide fullword
        $api20 = "NtClose" ascii wide fullword
        $api21 = "NtCreateFile" ascii wide fullword
        $api22 = "NtCreateMutant" ascii wide fullword
        $api23 = "NtDeviceIoControlFile" ascii wide fullword
        $api24 = "NtDuplicateObject" ascii wide fullword
        $api25 = "NtFreeVirtualMemory" ascii wide fullword
        $api26 = "NtOpenFile" ascii wide fullword
        $api27 = "NtOpenKey" ascii wide fullword
        $api28 = "NtOpenSection" ascii wide fullword
        $api29 = "NtProtectVirtualMemory" ascii wide fullword
        $api30 = "NtQueryValueKey" ascii wide fullword
        $api31 = "NtReadFile" ascii wide fullword
        $api32 = "NtSetInformationFile" ascii wide fullword
        $api33 = "NtWriteFile" ascii wide fullword
        $api34 = "RegCreateKeyExW" ascii wide fullword
        $api35 = "RegOpenKeyExA" ascii wide fullword
        $api36 = "RegQueryValueExA" ascii wide fullword
        $api37 = "RegSetValueExW" ascii wide fullword
        $api38 = "SetEndOfFile" ascii wide fullword
        $api39 = "ShellExecuteExW" ascii wide fullword
        $api40 = "WSAStartup" ascii wide fullword
        $api41 = "bind" ascii wide fullword
        $api42 = "closesocket" ascii wide fullword
        $api43 = "getsockname" ascii wide fullword
        $api44 = "setsockopt" ascii wide fullword
        $api45 = "socket" ascii wide fullword
        $api46 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and $api42 and $api43 and $api44 and $api45 and (not $api46)
}

rule APIARY_maniriho_2023_Delta_d2_0192 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoUninitialize" ascii wide fullword
        $api3 = "CreateProcessInternalW" ascii wide fullword
        $api4 = "DeleteFileW" ascii wide fullword
        $api5 = "FindResourceExW" ascii wide fullword
        $api6 = "GetAdaptersAddresses" ascii wide fullword
        $api7 = "GetAddrInfoW" ascii wide fullword
        $api8 = "GetBestInterfaceEx" ascii wide fullword
        $api9 = "GetFileAttributesW" ascii wide fullword
        $api10 = "GetFileSize" ascii wide fullword
        $api11 = "GetNativeSystemInfo" ascii wide fullword
        $api12 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api13 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api14 = "GetTempPathW" ascii wide fullword
        $api15 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api16 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api17 = "LdrGetDllHandle" ascii wide fullword
        $api18 = "NtAllocateVirtualMemory" ascii wide fullword
        $api19 = "NtClose" ascii wide fullword
        $api20 = "NtCreateFile" ascii wide fullword
        $api21 = "NtCreateMutant" ascii wide fullword
        $api22 = "NtDelayExecution" ascii wide fullword
        $api23 = "NtDeviceIoControlFile" ascii wide fullword
        $api24 = "NtDuplicateObject" ascii wide fullword
        $api25 = "NtFreeVirtualMemory" ascii wide fullword
        $api26 = "NtOpenFile" ascii wide fullword
        $api27 = "NtOpenKey" ascii wide fullword
        $api28 = "NtOpenSection" ascii wide fullword
        $api29 = "NtProtectVirtualMemory" ascii wide fullword
        $api30 = "NtQueryValueKey" ascii wide fullword
        $api31 = "NtReadFile" ascii wide fullword
        $api32 = "NtSetInformationFile" ascii wide fullword
        $api33 = "NtWriteFile" ascii wide fullword
        $api34 = "RegCreateKeyExW" ascii wide fullword
        $api35 = "RegOpenKeyExA" ascii wide fullword
        $api36 = "RegQueryValueExA" ascii wide fullword
        $api37 = "RegSetValueExW" ascii wide fullword
        $api38 = "SetEndOfFile" ascii wide fullword
        $api39 = "ShellExecuteExW" ascii wide fullword
        $api40 = "WSAStartup" ascii wide fullword
        $api41 = "bind" ascii wide fullword
        $api42 = "closesocket" ascii wide fullword
        $api43 = "getsockname" ascii wide fullword
        $api44 = "setsockopt" ascii wide fullword
        $api45 = "socket" ascii wide fullword
        $api46 = "NtOpenMutant" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and $api42 and $api43 and $api44 and $api45 and (not $api46)
}

rule APIARY_maniriho_2023_Delta_d2_0193 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoInitializeEx" ascii wide fullword
        $api1 = "CreateActCtxW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "DrawTextExW" ascii wide fullword
        $api4 = "FindFirstFileExW" ascii wide fullword
        $api5 = "FindResourceA" ascii wide fullword
        $api6 = "FindResourceExW" ascii wide fullword
        $api7 = "FindResourceW" ascii wide fullword
        $api8 = "GetCursorPos" ascii wide fullword
        $api9 = "GetFileAttributesW" ascii wide fullword
        $api10 = "GetFileSize" ascii wide fullword
        $api11 = "GetFileType" ascii wide fullword
        $api12 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api13 = "GetFileVersionInfoW" ascii wide fullword
        $api14 = "GetKeyState" ascii wide fullword
        $api15 = "GetNativeSystemInfo" ascii wide fullword
        $api16 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api17 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api18 = "GetTempPathW" ascii wide fullword
        $api19 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api20 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api21 = "IsDebuggerPresent" ascii wide fullword
        $api22 = "LdrGetDllHandle" ascii wide fullword
        $api23 = "LoadStringA" ascii wide fullword
        $api24 = "NtAllocateVirtualMemory" ascii wide fullword
        $api25 = "NtClose" ascii wide fullword
        $api26 = "NtCreateFile" ascii wide fullword
        $api27 = "NtCreateMutant" ascii wide fullword
        $api28 = "NtDelayExecution" ascii wide fullword
        $api29 = "NtDuplicateObject" ascii wide fullword
        $api30 = "NtFreeVirtualMemory" ascii wide fullword
        $api31 = "NtOpenKey" ascii wide fullword
        $api32 = "NtOpenMutant" ascii wide fullword
        $api33 = "NtOpenSection" ascii wide fullword
        $api34 = "NtProtectVirtualMemory" ascii wide fullword
        $api35 = "NtQueryValueKey" ascii wide fullword
        $api36 = "NtReadFile" ascii wide fullword
        $api37 = "NtResumeThread" ascii wide fullword
        $api38 = "NtWriteFile" ascii wide fullword
        $api39 = "RegOpenKeyExA" ascii wide fullword
        $api40 = "RegQueryValueExA" ascii wide fullword
        $api41 = "SHGetFolderPathW" ascii wide fullword
        $api42 = "SetErrorMode" ascii wide fullword
        $api43 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api44 = "SetWindowsHookExW" ascii wide fullword
        $api45 = "ShellExecuteExW" ascii wide fullword
        $api46 = "__exception__" ascii wide fullword
        $api47 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and $api42 and $api43 and $api44 and $api45 and $api46 and (not $api47)
}

rule APIARY_maniriho_2023_Delta_d2_0194 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoUninitialize" ascii wide fullword
        $api3 = "CreateActCtxW" ascii wide fullword
        $api4 = "CreateDirectoryW" ascii wide fullword
        $api5 = "CreateProcessInternalW" ascii wide fullword
        $api6 = "CreateThread" ascii wide fullword
        $api7 = "DeleteFileW" ascii wide fullword
        $api8 = "DrawTextExW" ascii wide fullword
        $api9 = "FindFirstFileExW" ascii wide fullword
        $api10 = "FindResourceA" ascii wide fullword
        $api11 = "FindResourceExW" ascii wide fullword
        $api12 = "GetFileAttributesW" ascii wide fullword
        $api13 = "GetFileSize" ascii wide fullword
        $api14 = "GetFileType" ascii wide fullword
        $api15 = "GetKeyState" ascii wide fullword
        $api16 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api17 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api18 = "GetTempPathW" ascii wide fullword
        $api19 = "LdrGetDllHandle" ascii wide fullword
        $api20 = "NtAllocateVirtualMemory" ascii wide fullword
        $api21 = "NtClose" ascii wide fullword
        $api22 = "NtCreateFile" ascii wide fullword
        $api23 = "NtCreateMutant" ascii wide fullword
        $api24 = "NtDelayExecution" ascii wide fullword
        $api25 = "NtDuplicateObject" ascii wide fullword
        $api26 = "NtFreeVirtualMemory" ascii wide fullword
        $api27 = "NtOpenFile" ascii wide fullword
        $api28 = "NtOpenKey" ascii wide fullword
        $api29 = "NtOpenMutant" ascii wide fullword
        $api30 = "NtOpenSection" ascii wide fullword
        $api31 = "NtProtectVirtualMemory" ascii wide fullword
        $api32 = "NtQueryDirectoryFile" ascii wide fullword
        $api33 = "NtQueryInformationFile" ascii wide fullword
        $api34 = "NtQueryValueKey" ascii wide fullword
        $api35 = "NtReadFile" ascii wide fullword
        $api36 = "NtSetInformationFile" ascii wide fullword
        $api37 = "NtWriteFile" ascii wide fullword
        $api38 = "OleInitialize" ascii wide fullword
        $api39 = "RegCreateKeyExW" ascii wide fullword
        $api40 = "RegSetValueExW" ascii wide fullword
        $api41 = "RemoveDirectoryA" ascii wide fullword
        $api42 = "SetEndOfFile" ascii wide fullword
        $api43 = "SetErrorMode" ascii wide fullword
        $api44 = "SetFileAttributesW" ascii wide fullword
        $api45 = "SetFilePointer" ascii wide fullword
        $api46 = "SetFilePointerEx" ascii wide fullword
        $api47 = "SetFileTime" ascii wide fullword
        $api48 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api49 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and $api42 and $api43 and $api44 and $api45 and $api46 and $api47 and $api48 and (not $api49)
}

rule APIARY_maniriho_2023_Delta_d2_0195 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoUninitialize" ascii wide fullword
        $api3 = "CreateActCtxW" ascii wide fullword
        $api4 = "CreateDirectoryW" ascii wide fullword
        $api5 = "CreateProcessInternalW" ascii wide fullword
        $api6 = "DeleteFileW" ascii wide fullword
        $api7 = "DrawTextExA" ascii wide fullword
        $api8 = "DrawTextExW" ascii wide fullword
        $api9 = "EnumWindows" ascii wide fullword
        $api10 = "FindFirstFileExW" ascii wide fullword
        $api11 = "FindResourceA" ascii wide fullword
        $api12 = "FindResourceExW" ascii wide fullword
        $api13 = "FindResourceW" ascii wide fullword
        $api14 = "FindWindowW" ascii wide fullword
        $api15 = "GetCursorPos" ascii wide fullword
        $api16 = "GetDiskFreeSpaceExW" ascii wide fullword
        $api17 = "GetFileAttributesW" ascii wide fullword
        $api18 = "GetFileSize" ascii wide fullword
        $api19 = "GetFileVersionInfoSizeW" ascii wide fullword
        $api20 = "GetFileVersionInfoW" ascii wide fullword
        $api21 = "GetForegroundWindow" ascii wide fullword
        $api22 = "GetKeyState" ascii wide fullword
        $api23 = "GetNativeSystemInfo" ascii wide fullword
        $api24 = "GetSystemDirectoryA" ascii wide fullword
        $api25 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api26 = "GetSystemWindowsDirectoryA" ascii wide fullword
        $api27 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api28 = "IsDebuggerPresent" ascii wide fullword
        $api29 = "LdrGetDllHandle" ascii wide fullword
        $api30 = "LoadStringA" ascii wide fullword
        $api31 = "NtAllocateVirtualMemory" ascii wide fullword
        $api32 = "NtClose" ascii wide fullword
        $api33 = "NtCreateFile" ascii wide fullword
        $api34 = "NtCreateMutant" ascii wide fullword
        $api35 = "NtDelayExecution" ascii wide fullword
        $api36 = "NtDeviceIoControlFile" ascii wide fullword
        $api37 = "NtDuplicateObject" ascii wide fullword
        $api38 = "NtFreeVirtualMemory" ascii wide fullword
        $api39 = "NtOpenFile" ascii wide fullword
        $api40 = "NtOpenKey" ascii wide fullword
        $api41 = "NtOpenKeyEx" ascii wide fullword
        $api42 = "NtOpenMutant" ascii wide fullword
        $api43 = "NtOpenSection" ascii wide fullword
        $api44 = "NtProtectVirtualMemory" ascii wide fullword
        $api45 = "NtQueryDirectoryFile" ascii wide fullword
        $api46 = "NtQueryInformationFile" ascii wide fullword
        $api47 = "NtQueryValueKey" ascii wide fullword
        $api48 = "NtReadFile" ascii wide fullword
        $api49 = "NtResumeThread" ascii wide fullword
        $api50 = "NtSetInformationFile" ascii wide fullword
        $api51 = "NtSetValueKey" ascii wide fullword
        $api52 = "NtWriteFile" ascii wide fullword
        $api53 = "RegCreateKeyExA" ascii wide fullword
        $api54 = "RegCreateKeyExW" ascii wide fullword
        $api55 = "RegDeleteKeyW" ascii wide fullword
        $api56 = "RegEnumValueW" ascii wide fullword
        $api57 = "RegOpenKeyExA" ascii wide fullword
        $api58 = "RegQueryInfoKeyW" ascii wide fullword
        $api59 = "RegQueryValueExA" ascii wide fullword
        $api60 = "RegSetValueExA" ascii wide fullword
        $api61 = "RegSetValueExW" ascii wide fullword
        $api62 = "RemoveDirectoryA" ascii wide fullword
        $api63 = "SHGetFolderPathW" ascii wide fullword
        $api64 = "SearchPathW" ascii wide fullword
        $api65 = "SendNotifyMessageA" ascii wide fullword
        $api66 = "SendNotifyMessageW" ascii wide fullword
        $api67 = "SetEndOfFile" ascii wide fullword
        $api68 = "SetErrorMode" ascii wide fullword
        $api69 = "SetFilePointer" ascii wide fullword
        $api70 = "SetFileTime" ascii wide fullword
        $api71 = "UuidCreate" ascii wide fullword
        $api72 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and $api42 and $api43 and $api44 and $api45 and $api46 and $api47 and $api48 and $api49 and $api50 and $api51 and $api52 and $api53 and $api54 and $api55 and $api56 and $api57 and $api58 and $api59 and $api60 and $api61 and $api62 and $api63 and $api64 and $api65 and $api66 and $api67 and $api68 and $api69 and $api70 and $api71 and (not $api72)
}

rule APIARY_maniriho_2023_Delta_d2_0196 {
    meta:
        dataset = "maniriho_2023"
        category = "Delta"
        d_min = 2
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoInitializeEx" ascii wide fullword
        $api2 = "CoInitializeSecurity" ascii wide fullword
        $api3 = "CoUninitialize" ascii wide fullword
        $api4 = "CopyFileA" ascii wide fullword
        $api5 = "CreateActCtxW" ascii wide fullword
        $api6 = "CreateDirectoryW" ascii wide fullword
        $api7 = "CreateProcessInternalW" ascii wide fullword
        $api8 = "CreateThread" ascii wide fullword
        $api9 = "CryptUnprotectData" ascii wide fullword
        $api10 = "DeleteFileW" ascii wide fullword
        $api11 = "DrawTextExW" ascii wide fullword
        $api12 = "FindFirstFileExW" ascii wide fullword
        $api13 = "FindResourceExW" ascii wide fullword
        $api14 = "FindResourceW" ascii wide fullword
        $api15 = "GetAdaptersAddresses" ascii wide fullword
        $api16 = "GetAddrInfoW" ascii wide fullword
        $api17 = "GetBestInterfaceEx" ascii wide fullword
        $api18 = "GetFileAttributesW" ascii wide fullword
        $api19 = "GetFileSize" ascii wide fullword
        $api20 = "GetFileType" ascii wide fullword
        $api21 = "GetForegroundWindow" ascii wide fullword
        $api22 = "GetKeyState" ascii wide fullword
        $api23 = "GetNativeSystemInfo" ascii wide fullword
        $api24 = "GetSystemDirectoryA" ascii wide fullword
        $api25 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api26 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api27 = "GetTempPathW" ascii wide fullword
        $api28 = "GlobalMemoryStatusEx" ascii wide fullword
        $api29 = "IsDebuggerPresent" ascii wide fullword
        $api30 = "LdrGetDllHandle" ascii wide fullword
        $api31 = "LookupPrivilegeValueW" ascii wide fullword
        $api32 = "NetGetJoinInformation" ascii wide fullword
        $api33 = "NtAllocateVirtualMemory" ascii wide fullword
        $api34 = "NtClose" ascii wide fullword
        $api35 = "NtCreateFile" ascii wide fullword
        $api36 = "NtCreateMutant" ascii wide fullword
        $api37 = "NtDelayExecution" ascii wide fullword
        $api38 = "NtDeviceIoControlFile" ascii wide fullword
        $api39 = "NtDuplicateObject" ascii wide fullword
        $api40 = "NtEnumerateKey" ascii wide fullword
        $api41 = "NtEnumerateValueKey" ascii wide fullword
        $api42 = "NtFreeVirtualMemory" ascii wide fullword
        $api43 = "NtOpenDirectoryObject" ascii wide fullword
        $api44 = "NtOpenFile" ascii wide fullword
        $api45 = "NtOpenKey" ascii wide fullword
        $api46 = "NtOpenKeyEx" ascii wide fullword
        $api47 = "NtOpenMutant" ascii wide fullword
        $api48 = "NtOpenSection" ascii wide fullword
        $api49 = "NtProtectVirtualMemory" ascii wide fullword
        $api50 = "NtQueryInformationFile" ascii wide fullword
        $api51 = "NtQueryValueKey" ascii wide fullword
        $api52 = "NtReadFile" ascii wide fullword
        $api53 = "NtResumeThread" ascii wide fullword
        $api54 = "NtSetValueKey" ascii wide fullword
        $api55 = "NtWriteFile" ascii wide fullword
        $api56 = "OleInitialize" ascii wide fullword
        $api57 = "RegCreateKeyExA" ascii wide fullword
        $api58 = "RegCreateKeyExW" ascii wide fullword
        $api59 = "RegEnumValueW" ascii wide fullword
        $api60 = "RegOpenKeyExA" ascii wide fullword
        $api61 = "RegQueryInfoKeyW" ascii wide fullword
        $api62 = "RegQueryValueExA" ascii wide fullword
        $api63 = "RegSetValueExW" ascii wide fullword
        $api64 = "SHGetFolderPathW" ascii wide fullword
        $api65 = "SearchPathW" ascii wide fullword
        $api66 = "SetErrorMode" ascii wide fullword
        $api67 = "SetFileAttributesW" ascii wide fullword
        $api68 = "SetFilePointer" ascii wide fullword
        $api69 = "SetInformationJobObject" ascii wide fullword
        $api70 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api71 = "SetWindowsHookExW" ascii wide fullword
        $api72 = "UuidCreate" ascii wide fullword
        $api73 = "WSAStartup" ascii wide fullword
        $api74 = "__exception__" ascii wide fullword
        $api75 = "closesocket" ascii wide fullword
        $api76 = "setsockopt" ascii wide fullword
        $api77 = "socket" ascii wide fullword
        $api78 = "LookupAccountSidW" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and $api42 and $api43 and $api44 and $api45 and $api46 and $api47 and $api48 and $api49 and $api50 and $api51 and $api52 and $api53 and $api54 and $api55 and $api56 and $api57 and $api58 and $api59 and $api60 and $api61 and $api62 and $api63 and $api64 and $api65 and $api66 and $api67 and $api68 and $api69 and $api70 and $api71 and $api72 and $api73 and $api74 and $api75 and $api76 and $api77 and (not $api78)
}

rule APIARY_maniriho_2023_Gamma_d2_0197 {
    meta:
        dataset = "maniriho_2023"
        category = "Gamma"
        d_min = 2
    strings:
        $api0 = "CoUninitialize" ascii wide fullword
        $api1 = "FindResourceA" ascii wide fullword
        $api2 = "GetFileAttributesW" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetSystemDirectoryA" ascii wide fullword
        $api5 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api6 = "MessageBoxTimeoutW" ascii wide fullword
        $api7 = "NtAllocateVirtualMemory" ascii wide fullword
        $api8 = "NtClose" ascii wide fullword
        $api9 = "NtCreateFile" ascii wide fullword
        $api10 = "NtCreateMutant" ascii wide fullword
        $api11 = "NtFreeVirtualMemory" ascii wide fullword
        $api12 = "NtOpenFile" ascii wide fullword
        $api13 = "NtOpenKey" ascii wide fullword
        $api14 = "NtOpenKeyEx" ascii wide fullword
        $api15 = "NtQueryDirectoryFile" ascii wide fullword
        $api16 = "NtQueryInformationFile" ascii wide fullword
        $api17 = "NtQueryValueKey" ascii wide fullword
        $api18 = "NtReadFile" ascii wide fullword
        $api19 = "SetErrorMode" ascii wide fullword
        $api20 = "SetFilePointer" ascii wide fullword
    condition:
        all of them
}

rule APIARY_maniriho_2023_Nu_d2_0198 {
    meta:
        dataset = "maniriho_2023"
        category = "Nu"
        d_min = 2
    strings:
        $api0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $api1 = "LdrGetDllHandle" ascii wide fullword
        $api2 = "NtClose" ascii wide fullword
        $api3 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}
