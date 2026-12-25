/*
 * APIARY-M (M1+M2+M3) Automatic YARA Rule Set (DT135)
 * Source Dataset: syeda_2024 | Generated UTC: 2026-11-29T12:23:33Z
 * Config Hash: 7ba385bb2f85 | d_MIN = 2 | k_ratio = 0.8
 * Rules: Raw=196 -> Final=58 (-70.41%)
 * M2 Softened=80, DeltaPruned=25 | M3 ValPruned=0, SetCoverDropped=93
 */


rule APIARYM_syeda_2024_Lambda_d2_0001 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 122
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "NtCreateMutant" ascii wide fullword
        $pos2 = "NtGetContextThread" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtQuerySystemInformation" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0002 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 115
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0003 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 107
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "SetErrorMode" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "GetSystemInfo" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0004 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 114
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "WSAStartup" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0005 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 104
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "CreateProcessInternalW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "NtGetContextThread" ascii wide fullword
        $pos5 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0006 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "FindResourceExW" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "GetSystemInfo" ascii wide fullword
        $pos5 = "GetTempPathW" ascii wide fullword
        $pos6 = "LoadStringW" ascii wide fullword
        $pos7 = "NtDelayExecution" ascii wide fullword
        $pos8 = "NtProtectVirtualMemory" ascii wide fullword
        $pos9 = "NtReadFile" ascii wide fullword
        $pos10 = "RegQueryValueExA" ascii wide fullword
        $pos11 = "SetErrorMode" ascii wide fullword
        $neg0 = "NtSetInformationFile" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0007 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 28
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "GetSystemInfo" ascii wide fullword
        $pos4 = "NtCreateMutant" ascii wide fullword
        $pos5 = "NtDuplicateObject" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtQueryDirectoryFile" ascii wide fullword
        $pos8 = "NtQuerySystemInformation" ascii wide fullword
        $pos9 = "NtReadFile" ascii wide fullword
        $pos10 = "NtResumeThread" ascii wide fullword
        $pos11 = "SetErrorMode" ascii wide fullword
        $neg0 = "GetSystemMetrics" ascii wide fullword
        $neg1 = "NtTerminateProcess" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0008 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "FindResourceExW" ascii wide fullword
        $pos1 = "LdrGetDllHandle" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "SetErrorMode" ascii wide fullword
        $neg0 = "GetSystemDirectoryW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0009 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 73
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "CreateProcessInternalW" ascii wide fullword
        $pos3 = "GetTimeZoneInformation" ascii wide fullword
        $pos4 = "NtQueryInformationFile" ascii wide fullword
        $pos5 = "NtQuerySystemInformation" ascii wide fullword
        $pos6 = "NtResumeThread" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0010 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0011 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "GetSystemInfo" ascii wide fullword
        $pos1 = "LdrGetDllHandle" ascii wide fullword
        $pos2 = "NtDeviceIoControlFile" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0012 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 63
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "NtTerminateProcess" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0013 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 79
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceExW" ascii wide fullword
        $pos2 = "NtGetContextThread" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtQuerySystemInformation" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0014 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 26
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "GetSystemInfo" ascii wide fullword
        $pos4 = "LoadStringW" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtDuplicateObject" ascii wide fullword
        $pos7 = "NtProtectVirtualMemory" ascii wide fullword
        $pos8 = "NtQuerySystemInformation" ascii wide fullword
        $pos9 = "NtReadFile" ascii wide fullword
        $pos10 = "NtResumeThread" ascii wide fullword
        $pos11 = "SetErrorMode" ascii wide fullword
        $neg0 = "GetSystemMetrics" ascii wide fullword
        $neg1 = "NtTerminateProcess" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0015 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 53
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CertControlStore" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
        $pos4 = "socket" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0016 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "GetSystemMetrics" ascii wide fullword
        $neg1 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0017 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "__exception__" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0018 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 84
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetTimeZoneInformation" ascii wide fullword
        $pos3 = "NtDuplicateObject" ascii wide fullword
        $pos4 = "NtQueryInformationFile" ascii wide fullword
        $pos5 = "NtQuerySystemInformation" ascii wide fullword
        $pos6 = "NtResumeThread" ascii wide fullword
        $pos7 = "NtWriteFile" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0019 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 53
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0020 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 107
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "SetErrorMode" ascii wide fullword
        $pos3 = "WSAStartup" ascii wide fullword
        $neg0 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0021 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "GetSystemInfo" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $neg0 = "GetSystemDirectoryW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0022 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 85
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeSecurity" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "RegQueryValueExA" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0023 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 47
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "FindResourceExW" ascii wide fullword
        $pos3 = "GetFileInformationByHandle" ascii wide fullword
        $pos4 = "GetTempPathW" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0024 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 99
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "RegSetValueExW" ascii wide fullword
        $pos4 = "UuidCreate" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0025 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 101
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtDeviceIoControlFile" ascii wide fullword
        $pos4 = "NtResumeThread" ascii wide fullword
        $pos5 = "RegSetValueExW" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0026 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 84
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "RegQueryValueExA" ascii wide fullword
        $pos5 = "socket" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0027 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "FindResourceExW" ascii wide fullword
        $pos3 = "GetFileInformationByHandle" ascii wide fullword
        $pos4 = "LoadResource" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtOpenFile" ascii wide fullword
        $pos7 = "NtProtectVirtualMemory" ascii wide fullword
        $pos8 = "NtQuerySystemInformation" ascii wide fullword
        $pos9 = "SHGetFolderPathW" ascii wide fullword
        $pos10 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0028 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 19
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "FindResourceExW" ascii wide fullword
        $pos4 = "GetNativeSystemInfo" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtDelayExecution" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtProtectVirtualMemory" ascii wide fullword
        $pos9 = "NtQueryInformationFile" ascii wide fullword
        $pos10 = "NtWriteFile" ascii wide fullword
        $pos11 = "OleInitialize" ascii wide fullword
        $neg0 = "NtTerminateProcess" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0029 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "NtGetContextThread" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "closesocket" ascii wide fullword
        $pos3 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0030 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 109
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "NtResumeThread" ascii wide fullword
        $pos3 = "SHGetFolderPathW" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0031 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "LoadStringW" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "SetErrorMode" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0032 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 35
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos2 = "WSAStartup" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
        $pos4 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0033 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "NtCreateMutant" ascii wide fullword
        $pos1 = "NtDuplicateObject" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0034 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 55
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0035 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "GetNativeSystemInfo" ascii wide fullword
        $pos1 = "NtDeviceIoControlFile" ascii wide fullword
        $pos2 = "RegQueryValueExA" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0036 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 87
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "WSAStartup" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0037 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "NtOpenProcess" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtQuerySystemInformation" ascii wide fullword
        $neg0 = "GetSystemDirectoryW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0038 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "GetSystemInfo" ascii wide fullword
        $pos2 = "LoadStringW" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "SetErrorMode" ascii wide fullword
        $neg0 = "GetSystemMetrics" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0039 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 90
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtOpenThread" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0040 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 52
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos4 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtOpenThread" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0041 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 48
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceExW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0042 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "SetErrorMode" ascii wide fullword
        $pos2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0043 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0044 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetComputerNameA" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0045 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "NtTerminateProcess" ascii wide fullword
        $pos1 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
        $neg1 = "NtReadFile" ascii wide fullword
        $neg2 = "WriteConsoleA" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0046 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 92
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "GetUserNameW" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0047 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 92
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
        $pos3 = "NtDeviceIoControlFile" ascii wide fullword
        $pos4 = "UuidCreate" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0048 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 37
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetComputerNameA" ascii wide fullword
        $pos2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos3 = "WSAStartup" ascii wide fullword
        $pos4 = "socket" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0049 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 30
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "NtWriteFile" ascii wide fullword
        $pos3 = "RegSetValueExW" ascii wide fullword
        $pos4 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0050 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "NtReadFile" ascii wide fullword
        $neg0 = "GetTimeZoneInformation" ascii wide fullword
        $neg1 = "LoadResource" ascii wide fullword
        $neg2 = "NtDuplicateObject" ascii wide fullword
        $neg3 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0051 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 94
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SHGetFolderPathW" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0052 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 90
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "NtCreateMutant" ascii wide fullword
        $pos4 = "NtDeviceIoControlFile" ascii wide fullword
        $pos5 = "NtOpenFile" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0053 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 79
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtDeviceIoControlFile" ascii wide fullword
        $pos3 = "NtOpenFile" ascii wide fullword
        $pos4 = "NtQueryInformationFile" ascii wide fullword
        $pos5 = "UuidCreate" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0054 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "FindResourceExW" ascii wide fullword
        $pos1 = "GetTempPathW" ascii wide fullword
        $pos2 = "LoadResource" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "RegOpenKeyExA" ascii wide fullword
        $neg0 = "NtSetInformationFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0055 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 84
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtQuerySystemInformation" ascii wide fullword
        $pos4 = "OleInitialize" ascii wide fullword
        $pos5 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0056 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 80
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "LoadStringW" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0057 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetSystemInfo" ascii wide fullword
        $pos2 = "NtCreateMutant" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtQuerySystemInformation" ascii wide fullword
        $pos5 = "SHGetFolderPathW" ascii wide fullword
        $neg0 = "NtOpenProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Lambda_d2_0058 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:23:33Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 83
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "7ba385bb2f85"
    strings:
        $pos0 = "CoUninitialize" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetTimeZoneInformation" ascii wide fullword
        $pos3 = "NtCreateMutant" ascii wide fullword
        $pos4 = "NtDuplicateObject" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "NtWriteFile" ascii wide fullword
    condition:
        7 of ($pos*)
}
