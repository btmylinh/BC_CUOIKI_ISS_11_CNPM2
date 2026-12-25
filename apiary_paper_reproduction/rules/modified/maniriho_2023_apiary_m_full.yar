/*
 * APIARY-M (M1+M2+M3) Automatic YARA Rule Set (DT135)
 * Source Dataset: maniriho_2023 | Generated UTC: 2026-11-29T12:24:34Z
 * Config Hash: 9ce1b2e4f15c | d_MIN = 2 | k_ratio = 0.8
 * Rules: Raw=281 -> Final=100 (-64.41%)
 * M2 Softened=99, DeltaPruned=97 | M3 ValPruned=1, SetCoverDropped=106
 */


rule APIARYM_maniriho_2023_Lambda_d2_0001 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 312
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "GetSystemDirectoryA" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "RegCreateKeyExA" ascii wide fullword
        $pos5 = "RegSetValueExA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0002 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 160
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "NtReadFile" ascii wide fullword
        $pos5 = "NtWriteFile" ascii wide fullword
        $pos6 = "RegCreateKeyExA" ascii wide fullword
        $pos7 = "RegOpenKeyExA" ascii wide fullword
        $pos8 = "RegQueryValueExA" ascii wide fullword
        $pos9 = "RegSetValueExA" ascii wide fullword
        $pos10 = "SetFilePointer" ascii wide fullword
        $pos11 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0003 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 131
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "ShellExecuteExW" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0004 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 154
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "NtWriteFile" ascii wide fullword
        $pos7 = "RegCreateKeyExA" ascii wide fullword
        $pos8 = "RegOpenKeyExA" ascii wide fullword
        $pos9 = "RegSetValueExA" ascii wide fullword
        $pos10 = "SetFilePointer" ascii wide fullword
        $pos11 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0005 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 105
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtFreeVirtualMemory" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0006 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 118
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8889"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtCreateFile" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtReadFile" ascii wide fullword
        $pos7 = "NtWriteFile" ascii wide fullword
        $pos8 = "SetErrorMode" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        8 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0007 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 84
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtCreateFile" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtFreeVirtualMemory" ascii wide fullword
        $pos7 = "NtProtectVirtualMemory" ascii wide fullword
        $pos8 = "NtReadFile" ascii wide fullword
        $pos9 = "NtTerminateProcess" ascii wide fullword
        $pos10 = "NtWriteFile" ascii wide fullword
        $pos11 = "SetErrorMode" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0008 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 44
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "NtTerminateProcess" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0009 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 49
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
        $pos5 = "RegCreateKeyExA" ascii wide fullword
        $pos6 = "SetFilePointer" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0010 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 53
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileSize" ascii wide fullword
        $pos1 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtDeviceIoControlFile" ascii wide fullword
        $pos4 = "NtDuplicateObject" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "NtResumeThread" ascii wide fullword
        $pos7 = "RegOpenKeyExA" ascii wide fullword
        $pos8 = "RegQueryValueExA" ascii wide fullword
        $pos9 = "WSAStartup" ascii wide fullword
        $pos10 = "closesocket" ascii wide fullword
        $pos11 = "setsockopt" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0011 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtDuplicateObject" ascii wide fullword
        $pos7 = "NtFreeVirtualMemory" ascii wide fullword
        $pos8 = "NtReadFile" ascii wide fullword
        $pos9 = "NtResumeThread" ascii wide fullword
        $pos10 = "NtTerminateProcess" ascii wide fullword
        $pos11 = "NtWriteFile" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0012 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 66
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "NtClose" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "Process32FirstW" ascii wide fullword
        $pos6 = "Process32NextW" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        6 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0013 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "DeleteFileW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "GetTempPathW" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtReadFile" ascii wide fullword
        $pos8 = "NtWriteFile" ascii wide fullword
        $pos9 = "RegOpenKeyExA" ascii wide fullword
        $pos10 = "RegQueryValueExA" ascii wide fullword
        $pos11 = "RegSetValueExW" ascii wide fullword
        $neg0 = "CreateActCtxW" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0014 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtDelayExecution" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtFreeVirtualMemory" ascii wide fullword
        $pos9 = "NtReadFile" ascii wide fullword
        $pos10 = "NtResumeThread" ascii wide fullword
        $pos11 = "NtWriteFile" ascii wide fullword
        $neg0 = "CreateActCtxW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0015 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 46
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindWindowA" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SetFileAttributesW" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0016 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtFreeVirtualMemory" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtQueryValueKey" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "SetErrorMode" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0017 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos2 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos3 = "NtDeviceIoControlFile" ascii wide fullword
        $pos4 = "NtDuplicateObject" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtQuerySystemInformation" ascii wide fullword
        $pos7 = "NtResumeThread" ascii wide fullword
        $pos8 = "NtSetInformationFile" ascii wide fullword
        $pos9 = "WSAStartup" ascii wide fullword
        $pos10 = "getsockname" ascii wide fullword
        $pos11 = "setsockopt" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0018 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 18
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "DeleteFileW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileSize" ascii wide fullword
        $pos4 = "NtCreateFile" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtQueryDirectoryFile" ascii wide fullword
        $pos7 = "NtReadFile" ascii wide fullword
        $pos8 = "NtWriteFile" ascii wide fullword
        $pos9 = "RegOpenKeyExA" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0019 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "DeleteFileW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "FindResourceA" ascii wide fullword
        $pos5 = "SetEndOfFile" ascii wide fullword
        $pos6 = "SetFileAttributesW" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0020 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenKey" ascii wide fullword
        $neg1 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0021 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "NtClose" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "NtQueryInformationFile" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0022 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 64
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetFileSize" ascii wide fullword
        $pos2 = "NtCreateFile" ascii wide fullword
        $pos3 = "NtFreeVirtualMemory" ascii wide fullword
        $pos4 = "NtQueryDirectoryFile" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "NtWriteFile" ascii wide fullword
        $pos7 = "SetFilePointer" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0023 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 83
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindWindowA" ascii wide fullword
        $pos1 = "GetTempPathW" ascii wide fullword
        $pos2 = "RegSetValueExA" ascii wide fullword
        $pos3 = "UnhookWindowsHookEx" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0024 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 20
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetNativeSystemInfo" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0025 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos3 = "NtCreateFile" ascii wide fullword
        $pos4 = "NtDeviceIoControlFile" ascii wide fullword
        $pos5 = "NtDuplicateObject" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtWriteFile" ascii wide fullword
        $pos8 = "WSAStartup" ascii wide fullword
        $pos9 = "closesocket" ascii wide fullword
        $pos10 = "setsockopt" ascii wide fullword
        $pos11 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0026 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "EnumWindows" ascii wide fullword
        $pos2 = "NtTerminateProcess" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0027 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos1 = "LdrGetDllHandle" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
        $neg1 = "NtQueryValueKey" ascii wide fullword
        $neg2 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0028 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 64
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtCreateFile" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtQueryDirectoryFile" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "NtWriteFile" ascii wide fullword
        $pos7 = "SetFilePointer" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        7 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0029 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "FindResourceA" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "LookupPrivilegeValueW" ascii wide fullword
        $pos5 = "RegSetValueExA" ascii wide fullword
        $pos6 = "RegSetValueExW" ascii wide fullword
        $pos7 = "WriteProcessMemory" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0030 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetFileType" ascii wide fullword
        $pos4 = "GetNativeSystemInfo" ascii wide fullword
        $pos5 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos6 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos7 = "NtCreateMutant" ascii wide fullword
        $pos8 = "NtDuplicateObject" ascii wide fullword
        $pos9 = "NtProtectVirtualMemory" ascii wide fullword
        $pos10 = "NtQueryDirectoryFile" ascii wide fullword
        $pos11 = "NtReadFile" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0031 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 51
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "NtSetInformationFile" ascii wide fullword
        $pos5 = "Process32FirstW" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0032 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 23
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "RegQueryValueExA" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0033 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetFileVersionInfoExW" ascii wide fullword
        $pos2 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $pos3 = "NtSetInformationFile" ascii wide fullword
        $pos4 = "WriteConsoleA" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0034 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "DeleteFileW" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "WriteConsoleA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0035 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtDeviceIoControlFile" ascii wide fullword
        $pos4 = "NtDuplicateObject" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtQuerySystemInformation" ascii wide fullword
        $pos7 = "NtResumeThread" ascii wide fullword
        $pos8 = "NtSetInformationFile" ascii wide fullword
        $pos9 = "WSAStartup" ascii wide fullword
        $pos10 = "getsockname" ascii wide fullword
        $pos11 = "setsockopt" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0036 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 20
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetFileType" ascii wide fullword
        $pos4 = "GetNativeSystemInfo" ascii wide fullword
        $pos5 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos6 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtProtectVirtualMemory" ascii wide fullword
        $pos9 = "NtQueryDirectoryFile" ascii wide fullword
        $pos10 = "NtReadFile" ascii wide fullword
        $pos11 = "NtWriteFile" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0037 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "CryptExportKey" ascii wide fullword
        $pos4 = "GetAdaptersAddresses" ascii wide fullword
        $pos5 = "GetBestInterfaceEx" ascii wide fullword
        $pos6 = "GetFileAttributesW" ascii wide fullword
        $pos7 = "GetFileSize" ascii wide fullword
        $pos8 = "GetFileType" ascii wide fullword
        $pos9 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos10 = "GetFileVersionInfoW" ascii wide fullword
        $pos11 = "GetSystemDirectoryW" ascii wide fullword
        $pos12 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos13 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos14 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos15 = "IsDebuggerPresent" ascii wide fullword
        $pos16 = "LdrGetDllHandle" ascii wide fullword
        $pos17 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos18 = "NtClose" ascii wide fullword
        $pos19 = "NtCreateFile" ascii wide fullword
        $pos20 = "NtCreateMutant" ascii wide fullword
        $pos21 = "NtDeviceIoControlFile" ascii wide fullword
        $pos22 = "NtDuplicateObject" ascii wide fullword
        $pos23 = "NtFreeVirtualMemory" ascii wide fullword
        $pos24 = "NtMapViewOfSection" ascii wide fullword
        $pos25 = "NtOpenDirectoryObject" ascii wide fullword
        $pos26 = "NtOpenKey" ascii wide fullword
        $pos27 = "NtOpenKeyEx" ascii wide fullword
        $pos28 = "NtOpenSection" ascii wide fullword
        $pos29 = "NtProtectVirtualMemory" ascii wide fullword
        $pos30 = "NtQueryDirectoryFile" ascii wide fullword
        $pos31 = "NtQueryKey" ascii wide fullword
        $pos32 = "NtQuerySystemInformation" ascii wide fullword
        $pos33 = "NtQueryValueKey" ascii wide fullword
        $pos34 = "NtReadFile" ascii wide fullword
        $pos35 = "NtResumeThread" ascii wide fullword
        $pos36 = "NtUnmapViewOfSection" ascii wide fullword
        $pos37 = "RegEnumValueW" ascii wide fullword
        $pos38 = "RegOpenKeyExW" ascii wide fullword
        $pos39 = "RegQueryInfoKeyW" ascii wide fullword
        $pos40 = "RegQueryValueExW" ascii wide fullword
        $pos41 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos42 = "SetErrorMode" ascii wide fullword
        $pos43 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0038 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetNativeSystemInfo" ascii wide fullword
        $pos1 = "NtClose" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0039 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "DeleteFileW" ascii wide fullword
        $pos3 = "FindResourceExA" ascii wide fullword
        $pos4 = "FindResourceW" ascii wide fullword
        $pos5 = "GetNativeSystemInfo" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "NtWriteFile" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0040 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8889"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileVersionInfoExW" ascii wide fullword
        $pos3 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
        $pos5 = "RegCreateKeyExA" ascii wide fullword
        $pos6 = "RegSetValueExA" ascii wide fullword
        $pos7 = "RegSetValueExW" ascii wide fullword
        $pos8 = "__exception__" ascii wide fullword
    condition:
        8 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0041 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 19
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8889"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtCreateMutant" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtOpenDirectoryObject" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtQueryValueKey" ascii wide fullword
        $pos8 = "NtTerminateProcess" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        8 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0042 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtCreateMutant" ascii wide fullword
        $pos7 = "NtFreeVirtualMemory" ascii wide fullword
        $pos8 = "NtWriteFile" ascii wide fullword
        $pos9 = "Process32FirstW" ascii wide fullword
        $pos10 = "Process32NextW" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0043 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 20
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "DeleteFileW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "GetFileAttributesW" ascii wide fullword
        $pos5 = "GetFileSize" ascii wide fullword
        $pos6 = "GetTempPathW" ascii wide fullword
        $pos7 = "NtDelayExecution" ascii wide fullword
        $pos8 = "NtProtectVirtualMemory" ascii wide fullword
        $pos9 = "NtReadFile" ascii wide fullword
        $pos10 = "NtWriteFile" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "GetSystemDirectoryW" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0044 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 85
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetFileSize" ascii wide fullword
        $pos4 = "GetSystemDirectoryA" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtCreateMutant" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtFreeVirtualMemory" ascii wide fullword
        $pos9 = "NtQueryDirectoryFile" ascii wide fullword
        $pos10 = "NtReadFile" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0045 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetSystemMetrics" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtClose" ascii wide fullword
        $pos6 = "NtCreateFile" ascii wide fullword
        $pos7 = "NtFreeVirtualMemory" ascii wide fullword
        $pos8 = "NtReadFile" ascii wide fullword
        $pos9 = "NtTerminateProcess" ascii wide fullword
        $pos10 = "NtWriteFile" ascii wide fullword
        $pos11 = "RegOpenKeyExA" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0046 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "GetTempPathW" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtReadFile" ascii wide fullword
        $pos8 = "NtWriteFile" ascii wide fullword
        $pos9 = "RegOpenKeyExA" ascii wide fullword
        $pos10 = "RegQueryValueExA" ascii wide fullword
        $pos11 = "__exception__" ascii wide fullword
        $neg0 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0047 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileType" ascii wide fullword
        $pos4 = "GetFileVersionInfoW" ascii wide fullword
        $pos5 = "GetNativeSystemInfo" ascii wide fullword
        $pos6 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos7 = "NtDeviceIoControlFile" ascii wide fullword
        $pos8 = "NtEnumerateKey" ascii wide fullword
        $pos9 = "NtEnumerateValueKey" ascii wide fullword
        $pos10 = "NtOpenDirectoryObject" ascii wide fullword
        $pos11 = "NtProtectVirtualMemory" ascii wide fullword
        $pos12 = "NtReadFile" ascii wide fullword
        $pos13 = "NtResumeThread" ascii wide fullword
        $pos14 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos15 = "SetFilePointerEx" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0048 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 27
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0049 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
        $neg1 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0050 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "NtClose" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "NtQueryInformationFile" ascii wide fullword
        $pos3 = "NtQueryValueKey" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0051 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "NtSetInformationFile" ascii wide fullword
        $pos2 = "RegQueryValueExA" ascii wide fullword
        $pos3 = "SetEndOfFile" ascii wide fullword
        $pos4 = "WSAStartup" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0052 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "DeleteFileW" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0053 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 30
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "LoadStringA" ascii wide fullword
        $pos2 = "NtTerminateProcess" ascii wide fullword
        $pos3 = "NtWriteFile" ascii wide fullword
        $pos4 = "OleInitialize" ascii wide fullword
        $pos5 = "RegSetValueExA" ascii wide fullword
        $pos6 = "UnhookWindowsHookEx" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0054 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9091"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "GetFileVersionInfoW" ascii wide fullword
        $pos3 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos4 = "LookupPrivilegeValueW" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "RegSetValueExW" ascii wide fullword
        $pos7 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos8 = "ShellExecuteExW" ascii wide fullword
        $pos9 = "WSAStartup" ascii wide fullword
        $pos10 = "closesocket" ascii wide fullword
    condition:
        10 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0055 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 23
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9091"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "GetFileSize" ascii wide fullword
        $pos2 = "NtDeviceIoControlFile" ascii wide fullword
        $pos3 = "NtDuplicateObject" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "SetFilePointer" ascii wide fullword
        $pos7 = "WSAStartup" ascii wide fullword
        $pos8 = "closesocket" ascii wide fullword
        $pos9 = "setsockopt" ascii wide fullword
        $pos10 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0056 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "GetNativeSystemInfo" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtResumeThread" ascii wide fullword
        $pos5 = "NtSetInformationFile" ascii wide fullword
        $pos6 = "Process32FirstW" ascii wide fullword
        $pos7 = "RegQueryValueExA" ascii wide fullword
        $pos8 = "RegSetValueExW" ascii wide fullword
        $pos9 = "closesocket" ascii wide fullword
        $pos10 = "getsockname" ascii wide fullword
        $pos11 = "setsockopt" ascii wide fullword
    condition:
        11 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0057 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 119
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileAttributesW" ascii wide fullword
        $pos1 = "GetSystemDirectoryA" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "NtCreateMutant" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "NtWriteFile" ascii wide fullword
        $pos7 = "RegCreateKeyExA" ascii wide fullword
        $pos8 = "RegOpenKeyExA" ascii wide fullword
        $pos9 = "RegQueryValueExA" ascii wide fullword
        $pos10 = "RegSetValueExA" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0058 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 17
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "DeleteFileW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileAttributesW" ascii wide fullword
        $pos4 = "GetNativeSystemInfo" ascii wide fullword
        $pos5 = "GetTempPathW" ascii wide fullword
        $pos6 = "NtDelayExecution" ascii wide fullword
        $pos7 = "NtReadFile" ascii wide fullword
        $pos8 = "NtWriteFile" ascii wide fullword
        $pos9 = "RegOpenKeyExA" ascii wide fullword
        $pos10 = "RegQueryValueExA" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0059 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 77
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetFileType" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtFreeVirtualMemory" ascii wide fullword
        $pos7 = "NtReadFile" ascii wide fullword
        $pos8 = "NtWriteFile" ascii wide fullword
        $pos9 = "RegOpenKeyExA" ascii wide fullword
        $pos10 = "SetErrorMode" ascii wide fullword
        $pos11 = "__exception__" ascii wide fullword
        $neg0 = "DrawTextExW" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0060 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "DeleteFileW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileAttributesW" ascii wide fullword
        $pos4 = "GetFileType" ascii wide fullword
        $pos5 = "GetNativeSystemInfo" ascii wide fullword
        $pos6 = "GetTempPathW" ascii wide fullword
        $pos7 = "NtDelayExecution" ascii wide fullword
        $pos8 = "NtQueryDirectoryFile" ascii wide fullword
        $pos9 = "NtReadFile" ascii wide fullword
        $pos10 = "NtWriteFile" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "CreateActCtxW" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0061 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 28
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "NtCreateFile" ascii wide fullword
        $pos4 = "NtCreateMutant" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtQueryDirectoryFile" ascii wide fullword
        $pos7 = "NtReadFile" ascii wide fullword
        $pos8 = "NtWriteFile" ascii wide fullword
        $pos9 = "RegCreateKeyExW" ascii wide fullword
        $pos10 = "RegSetValueExW" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0062 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtFreeVirtualMemory" ascii wide fullword
        $pos7 = "NtReadFile" ascii wide fullword
        $pos8 = "NtTerminateProcess" ascii wide fullword
        $pos9 = "NtWriteFile" ascii wide fullword
        $pos10 = "SetFileAttributesW" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0063 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtClose" ascii wide fullword
        $pos6 = "NtCreateFile" ascii wide fullword
        $pos7 = "NtFreeVirtualMemory" ascii wide fullword
        $pos8 = "NtReadFile" ascii wide fullword
        $pos9 = "NtTerminateProcess" ascii wide fullword
        $pos10 = "SetErrorMode" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0064 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "NtWriteFile" ascii wide fullword
        $pos7 = "RegCreateKeyExA" ascii wide fullword
        $pos8 = "RegOpenKeyExA" ascii wide fullword
        $pos9 = "SetFileAttributesW" ascii wide fullword
        $pos10 = "SetFilePointer" ascii wide fullword
        $pos11 = "__exception__" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0065 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindResourceA" ascii wide fullword
        $pos1 = "GetSystemMetrics" ascii wide fullword
        $pos2 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtFreeVirtualMemory" ascii wide fullword
        $pos7 = "NtMapViewOfSection" ascii wide fullword
        $pos8 = "RegOpenKeyExW" ascii wide fullword
        $pos9 = "RegQueryValueExW" ascii wide fullword
        $pos10 = "SetErrorMode" ascii wide fullword
        $pos11 = "SetWindowsHookExA" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0066 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtFreeVirtualMemory" ascii wide fullword
        $pos6 = "NtOpenKey" ascii wide fullword
        $pos7 = "NtQueryValueKey" ascii wide fullword
        $pos8 = "NtTerminateProcess" ascii wide fullword
        $pos9 = "NtUnmapViewOfSection" ascii wide fullword
        $pos10 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "GetSystemDirectoryW" ascii wide fullword
        $neg1 = "NtMapViewOfSection" ascii wide fullword
        $neg2 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0067 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CreateActCtxW" ascii wide fullword
        $pos3 = "CreateDirectoryW" ascii wide fullword
        $pos4 = "DeleteFileW" ascii wide fullword
        $pos5 = "DrawTextExW" ascii wide fullword
        $pos6 = "FindFirstFileExW" ascii wide fullword
        $pos7 = "FindResourceExW" ascii wide fullword
        $pos8 = "GetFileAttributesW" ascii wide fullword
        $pos9 = "GetFileSize" ascii wide fullword
        $pos10 = "GetForegroundWindow" ascii wide fullword
        $pos11 = "GetNativeSystemInfo" ascii wide fullword
        $pos12 = "GetSystemDirectoryW" ascii wide fullword
        $pos13 = "GetSystemMetrics" ascii wide fullword
        $pos14 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos15 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos16 = "GetTempPathW" ascii wide fullword
        $pos17 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos18 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos19 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos20 = "LdrGetDllHandle" ascii wide fullword
        $pos21 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos22 = "NtClose" ascii wide fullword
        $pos23 = "NtCreateFile" ascii wide fullword
        $pos24 = "NtCreateMutant" ascii wide fullword
        $pos25 = "NtDuplicateObject" ascii wide fullword
        $pos26 = "NtFreeVirtualMemory" ascii wide fullword
        $pos27 = "NtMapViewOfSection" ascii wide fullword
        $pos28 = "NtOpenKey" ascii wide fullword
        $pos29 = "NtOpenMutant" ascii wide fullword
        $pos30 = "NtOpenSection" ascii wide fullword
        $pos31 = "NtProtectVirtualMemory" ascii wide fullword
        $pos32 = "NtQueryDirectoryFile" ascii wide fullword
        $pos33 = "NtQueryInformationFile" ascii wide fullword
        $pos34 = "NtQuerySystemInformation" ascii wide fullword
        $pos35 = "NtQueryValueKey" ascii wide fullword
        $pos36 = "NtReadFile" ascii wide fullword
        $pos37 = "NtUnmapViewOfSection" ascii wide fullword
        $pos38 = "NtWriteFile" ascii wide fullword
        $pos39 = "OleInitialize" ascii wide fullword
        $pos40 = "RegOpenKeyExA" ascii wide fullword
        $pos41 = "RegOpenKeyExW" ascii wide fullword
        $pos42 = "RegQueryValueExA" ascii wide fullword
        $pos43 = "RegQueryValueExW" ascii wide fullword
        $pos44 = "SetErrorMode" ascii wide fullword
        $pos45 = "SetFilePointer" ascii wide fullword
        $pos46 = "SetFilePointerEx" ascii wide fullword
        $neg0 = "GetKeyState" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0068 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos1 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos2 = "RegOpenKeyExW" ascii wide fullword
        $neg0 = "NtClose" ascii wide fullword
        $neg1 = "NtCreateMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0069 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 79
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "MessageBoxTimeoutA" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0070 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "Process32FirstW" ascii wide fullword
        $pos2 = "RegCreateKeyExA" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "getsockname" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0071 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 29
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtQueryKey" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "WriteProcessMemory" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0072 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0073 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos1 = "NtClose" ascii wide fullword
        $pos2 = "NtTerminateProcess" ascii wide fullword
        $pos3 = "WSAStartup" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0074 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindResourceExA" ascii wide fullword
        $pos1 = "MessageBoxTimeoutA" ascii wide fullword
        $pos2 = "NtQueueApcThread" ascii wide fullword
        $pos3 = "RemoveDirectoryW" ascii wide fullword
        $pos4 = "getsockname" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0075 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CoGetClassObject" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos3 = "IWbemServices_ExecQuery" ascii wide fullword
        $pos4 = "WriteProcessMemory" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0076 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "NtClose" ascii wide fullword
        $pos2 = "NtQuerySystemInformation" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $neg0 = "NtOpenKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0077 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 124
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0078 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos1 = "NtClose" ascii wide fullword
        $pos2 = "NtCreateMutant" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0079 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CoGetClassObject" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos3 = "NtSetInformationFile" ascii wide fullword
        $pos4 = "Process32FirstW" ascii wide fullword
        $pos5 = "RegCreateKeyExA" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0080 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetSystemDirectoryA" ascii wide fullword
        $pos2 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0081 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0082 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetFileVersionInfoExW" ascii wide fullword
        $pos2 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "UnhookWindowsHookEx" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0083 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindResourceExA" ascii wide fullword
        $pos3 = "GetSystemDirectoryA" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0084 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 52
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtCreateFile" ascii wide fullword
        $pos3 = "NtFreeVirtualMemory" ascii wide fullword
        $pos4 = "NtReadFile" ascii wide fullword
        $pos5 = "NtWriteFile" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0085 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 41
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "Process32FirstW" ascii wide fullword
        $pos5 = "Process32NextW" ascii wide fullword
        $pos6 = "SetFileAttributesW" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0086 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetNativeSystemInfo" ascii wide fullword
        $pos2 = "RtlAddVectoredContinueHandler" ascii wide fullword
        $pos3 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
        $pos6 = "socket" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0087 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "MessageBoxTimeoutA" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtOpenKey" ascii wide fullword
        $pos4 = "NtQueryValueKey" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $neg0 = "NtAllocateVirtualMemory" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0088 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "MessageBoxTimeoutA" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
        $pos5 = "SetFileAttributesW" ascii wide fullword
        $pos6 = "SetFilePointer" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0089 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "LoadStringA" ascii wide fullword
        $pos2 = "NtWriteFile" ascii wide fullword
        $pos3 = "OleInitialize" ascii wide fullword
        $pos4 = "SetFileAttributesW" ascii wide fullword
        $pos5 = "SetFilePointer" ascii wide fullword
        $pos6 = "SetWindowsHookExA" ascii wide fullword
        $pos7 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0090 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "NtWriteFile" ascii wide fullword
        $pos7 = "Process32FirstW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0091 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "LoadStringA" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "OleInitialize" ascii wide fullword
        $pos7 = "SetWindowsHookExA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0092 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "EnumWindows" ascii wide fullword
        $pos2 = "FindResourceExA" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtSetInformationFile" ascii wide fullword
        $pos5 = "RegSetValueExW" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
        $pos7 = "setsockopt" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0093 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetFileVersionInfoW" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtSetInformationFile" ascii wide fullword
        $pos6 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0094 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "FindResourceA" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
        $pos5 = "OutputDebugStringA" ascii wide fullword
        $pos6 = "SetFilePointer" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0095 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8889"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "GetUserNameW" ascii wide fullword
        $pos5 = "LookupPrivilegeValueW" ascii wide fullword
        $pos6 = "NtReadVirtualMemory" ascii wide fullword
        $pos7 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos8 = "SetFileAttributesW" ascii wide fullword
    condition:
        8 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0096 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "MessageBoxTimeoutW" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtCreateFile" ascii wide fullword
        $pos4 = "NtQueryValueKey" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "SetFilePointerEx" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0097 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "LoadStringA" ascii wide fullword
        $pos1 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtCreateFile" ascii wide fullword
        $pos4 = "NtMapViewOfSection" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "SetErrorMode" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
        $neg0 = "FindResourceExW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0098 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtCreateFile" ascii wide fullword
        $pos4 = "NtOpenKey" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtQueryValueKey" ascii wide fullword
        $pos7 = "NtTerminateProcess" ascii wide fullword
        $neg0 = "NtFreeVirtualMemory" ascii wide fullword
        $neg1 = "NtOpenKeyEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0099 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos4 = "NtDeviceIoControlFile" ascii wide fullword
        $pos5 = "RegOpenKeyExA" ascii wide fullword
        $pos6 = "RtlAddVectoredContinueHandler" ascii wide fullword
        $pos7 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos8 = "SearchPathW" ascii wide fullword
        $pos9 = "ShellExecuteExW" ascii wide fullword
    condition:
        9 of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0100 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:24:34Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "GetFileAttributesW" ascii wide fullword
        $pos1 = "MessageBoxTimeoutW" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtCreateFile" ascii wide fullword
        $pos4 = "NtMapViewOfSection" ascii wide fullword
        $pos5 = "NtQueryDirectoryFile" ascii wide fullword
        $pos6 = "NtQueryValueKey" ascii wide fullword
        $pos7 = "NtTerminateProcess" ascii wide fullword
        $pos8 = "SetErrorMode" ascii wide fullword
        $neg0 = "GetSystemDirectoryW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}
