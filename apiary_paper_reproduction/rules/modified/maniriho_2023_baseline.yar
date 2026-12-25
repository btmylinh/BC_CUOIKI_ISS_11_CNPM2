/*
 * APIARY-Baseline Automatic YARA Rule Set (DT135)
 * Source Dataset: maniriho_2023 | Generated UTC: 2026-11-29T12:23:35Z
 * Config Hash: c9cd72b4f2d7 | d_MIN = 2 | k_ratio = 0.85
 * Rules: Raw=281 -> Final=190 (-32.38%)
 * M2 Softened=0, DeltaPruned=0 | M3 ValPruned=0, SetCoverDropped=0
 */


rule APIARYM_maniriho_2023_Lambda_d2_0001 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "MessageBoxTimeoutA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0002 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "MessageBoxTimeoutA" ascii wide fullword
        $pos2 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0003 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0004 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetKeyboardState" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "NtQueryFullAttributesFile" ascii wide fullword
        $pos3 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0005 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "MessageBoxTimeoutA" ascii wide fullword
        $pos3 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0006 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "EnumWindows" ascii wide fullword
        $pos2 = "NtTerminateProcess" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0007 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "RegSetValueExA" ascii wide fullword
        $pos3 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0008 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "OutputDebugStringA" ascii wide fullword
        $pos3 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0009 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "RegDeleteValueA" ascii wide fullword
        $pos3 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0010 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "RegDeleteValueA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0011 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0012 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindWindowA" ascii wide fullword
        $pos1 = "GetTempPathW" ascii wide fullword
        $pos2 = "RegSetValueExA" ascii wide fullword
        $pos3 = "UnhookWindowsHookEx" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0013 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindResourceExA" ascii wide fullword
        $pos1 = "MessageBoxTimeoutA" ascii wide fullword
        $pos2 = "NtQueueApcThread" ascii wide fullword
        $pos3 = "RemoveDirectoryW" ascii wide fullword
        $pos4 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0014 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "MessageBoxTimeoutA" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0015 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "GetKeyboardState" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0016 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 19
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindWindowA" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0017 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtQueryKey" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0018 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "Process32FirstW" ascii wide fullword
        $pos2 = "RegCreateKeyExA" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0019 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0020 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoGetClassObject" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos3 = "IWbemServices_ExecQuery" ascii wide fullword
        $pos4 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0021 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "Process32FirstW" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0022 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 312
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0023 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 96
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0024 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 23
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetTempPathW" ascii wide fullword
        $pos2 = "RegDeleteValueA" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "UnhookWindowsHookEx" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0025 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "NtSetInformationFile" ascii wide fullword
        $pos4 = "OutputDebugStringA" ascii wide fullword
        $pos5 = "Process32FirstW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0026 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0027 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 40
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "GetSystemDirectoryA" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0028 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0029 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0030 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "Process32FirstW" ascii wide fullword
        $pos2 = "Process32NextW" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "UnhookWindowsHookEx" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0031 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 15
        val_precision = "0.9375"
        val_fp = 1
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtWriteFile" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "SetFileAttributesW" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0032 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "MessageBoxTimeoutA" ascii wide fullword
        $pos5 = "SetWindowsHookExA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0033 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "FindWindowA" ascii wide fullword
        $pos3 = "GetFileType" ascii wide fullword
        $pos4 = "SetFileAttributesW" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0034 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "MessageBoxTimeoutW" ascii wide fullword
        $pos4 = "RegQueryValueExA" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0035 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindResourceExA" ascii wide fullword
        $pos3 = "MessageBoxTimeoutA" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0036 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "NtSetInformationFile" ascii wide fullword
        $pos5 = "Process32FirstW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0037 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "NtSetInformationFile" ascii wide fullword
        $pos4 = "SetWindowsHookExA" ascii wide fullword
        $pos5 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0038 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 14
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "WriteProcessMemory" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0039 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "FindWindowA" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "Process32NextW" ascii wide fullword
        $pos5 = "RegDeleteValueA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0040 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "Process32FirstW" ascii wide fullword
        $pos3 = "Process32NextW" ascii wide fullword
        $pos4 = "WriteProcessMemory" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0041 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetFileVersionInfoExW" ascii wide fullword
        $pos2 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "UnhookWindowsHookEx" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0042 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0043 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceExA" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "NtQueryFullAttributesFile" ascii wide fullword
        $pos4 = "UnhookWindowsHookEx" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0044 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetFileVersionInfoExW" ascii wide fullword
        $pos2 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $pos3 = "NtSetInformationFile" ascii wide fullword
        $pos4 = "WriteConsoleA" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0045 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoGetClassObject" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos3 = "NtSetInformationFile" ascii wide fullword
        $pos4 = "Process32FirstW" ascii wide fullword
        $pos5 = "RegCreateKeyExA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0046 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "FindWindowA" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "Process32NextW" ascii wide fullword
        $pos5 = "WriteProcessMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0047 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "RegQueryValueExA" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0048 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0049 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 49
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0050 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 68
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "MessageBoxTimeoutA" ascii wide fullword
        $pos5 = "RegSetValueExA" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0051 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoGetClassObject" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "RegDeleteValueA" ascii wide fullword
        $pos5 = "RegSetValueExA" ascii wide fullword
        $pos6 = "SetWindowsHookExA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0052 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "SetFileAttributesW" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0053 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "FindWindowA" ascii wide fullword
        $pos3 = "GetFileType" ascii wide fullword
        $pos4 = "GetTempPathW" ascii wide fullword
        $pos5 = "WriteProcessMemory" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0054 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0055 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceExA" ascii wide fullword
        $pos2 = "FindWindowA" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "MessageBoxTimeoutA" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0056 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "FindResourceA" ascii wide fullword
        $pos3 = "FindWindowA" ascii wide fullword
        $pos4 = "LoadStringA" ascii wide fullword
        $pos5 = "RegSetValueExA" ascii wide fullword
        $pos6 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0057 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "Process32FirstW" ascii wide fullword
        $pos4 = "Process32NextW" ascii wide fullword
        $pos5 = "RegDeleteKeyW" ascii wide fullword
        $pos6 = "RegSetValueExA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0058 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "GetSystemDirectoryA" ascii wide fullword
        $pos3 = "NtSetValueKey" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
        $pos5 = "SetEndOfFile" ascii wide fullword
        $pos6 = "SetFilePointer" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0059 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "Process32FirstW" ascii wide fullword
        $pos5 = "Process32NextW" ascii wide fullword
        $pos6 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0060 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "NtQuerySystemInformation" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "RegSetValueExW" ascii wide fullword
        $pos4 = "RtlAddVectoredContinueHandler" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
        $pos6 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0061 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "RegSetValueExA" ascii wide fullword
        $pos4 = "UnhookWindowsHookEx" ascii wide fullword
        $pos5 = "WriteProcessMemory" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0062 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "GetDiskFreeSpaceW" ascii wide fullword
        $pos2 = "GetSystemDirectoryA" ascii wide fullword
        $pos3 = "NtSetInformationFile" ascii wide fullword
        $pos4 = "Process32FirstW" ascii wide fullword
        $pos5 = "RegSetValueExW" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0063 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "NtSetInformationFile" ascii wide fullword
        $pos2 = "RegQueryValueExA" ascii wide fullword
        $pos3 = "SetEndOfFile" ascii wide fullword
        $pos4 = "WSAStartup" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0064 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetNativeSystemInfo" ascii wide fullword
        $pos2 = "RtlAddVectoredContinueHandler" ascii wide fullword
        $pos3 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
        $pos5 = "getsockname" ascii wide fullword
        $pos6 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0065 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileVersionInfoExW" ascii wide fullword
        $pos1 = "GetFileVersionInfoSizeExW" ascii wide fullword
        $pos2 = "RegSetValueExA" ascii wide fullword
        $pos3 = "RemoveDirectoryW" ascii wide fullword
        $pos4 = "UnhookWindowsHookEx" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0066 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "GetSystemDirectoryA" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "WriteProcessMemory" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0067 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetSystemDirectoryA" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "RegDeleteValueA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "WriteProcessMemory" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0068 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "MessageBoxTimeoutW" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "Process32FirstW" ascii wide fullword
        $pos6 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0069 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "GetUserNameW" ascii wide fullword
        $pos3 = "OutputDebugStringA" ascii wide fullword
        $pos4 = "UnhookWindowsHookEx" ascii wide fullword
        $pos5 = "WriteProcessMemory" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0070 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindWindowA" ascii wide fullword
        $pos2 = "LoadStringA" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0071 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindResourceA" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "GetSystemDirectoryA" ascii wide fullword
        $pos3 = "NtSetInformationFile" ascii wide fullword
        $pos4 = "WriteProcessMemory" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
        $pos6 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0072 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0073 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0074 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0075 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
        $pos5 = "RegSetValueExW" ascii wide fullword
        $pos6 = "ShellExecuteExW" ascii wide fullword
        $pos7 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0076 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0077 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "FindResourceExA" ascii wide fullword
        $pos3 = "FindWindowA" ascii wide fullword
        $pos4 = "GetTempPathW" ascii wide fullword
        $pos5 = "NtSetInformationFile" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "SetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0078 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0079 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "LoadStringA" ascii wide fullword
        $pos4 = "RegSetValueExA" ascii wide fullword
        $pos5 = "SetFileAttributesW" ascii wide fullword
        $pos6 = "UnhookWindowsHookEx" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0080 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtEnumerateKey" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtWriteFile" ascii wide fullword
        $pos6 = "Process32FirstW" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0081 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "GetUserNameA" ascii wide fullword
        $pos4 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos5 = "MessageBoxTimeoutW" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0082 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetSystemDirectoryA" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "Process32FirstW" ascii wide fullword
        $pos6 = "WriteProcessMemory" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0083 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "FindResourceExA" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "LoadStringA" ascii wide fullword
        $pos5 = "RegSetValueExA" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
        $pos7 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0084 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0085 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0086 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0087 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "NtWriteFile" ascii wide fullword
        $pos4 = "Process32FirstW" ascii wide fullword
        $pos5 = "RegQueryValueExA" ascii wide fullword
        $pos6 = "WSAStartup" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0088 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0089 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "NtWriteFile" ascii wide fullword
        $pos5 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos6 = "RtlRemoveVectoredExceptionHandler" ascii wide fullword
        $pos7 = "SetFilePointer" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0090 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 30
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0091 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "DeleteFileW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "FindResourceA" ascii wide fullword
        $pos5 = "RegSetValueExW" ascii wide fullword
        $pos6 = "SetEndOfFile" ascii wide fullword
        $pos7 = "SetFileAttributesW" ascii wide fullword
        $pos8 = "SetFilePointerEx" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0092 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0093 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "EnumWindows" ascii wide fullword
        $pos2 = "FindResourceExA" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtSetInformationFile" ascii wide fullword
        $pos5 = "RegQueryValueExA" ascii wide fullword
        $pos6 = "RegSetValueExW" ascii wide fullword
        $pos7 = "SetEndOfFile" ascii wide fullword
        $pos8 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0094 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "NtSetInformationFile" ascii wide fullword
        $pos5 = "Process32FirstW" ascii wide fullword
        $pos6 = "RegQueryValueExA" ascii wide fullword
        $pos7 = "RegSetValueExW" ascii wide fullword
        $pos8 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0095 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0096 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "GetForegroundWindow" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtQueueApcThread" ascii wide fullword
        $pos5 = "NtReadFile" ascii wide fullword
        $pos6 = "NtSetInformationFile" ascii wide fullword
        $pos7 = "RegSetValueExW" ascii wide fullword
        $pos8 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos9 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0097 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "DeleteFileW" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetSystemWindowsDirectoryA" ascii wide fullword
        $pos4 = "MessageBoxTimeoutA" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "RegCreateKeyExA" ascii wide fullword
        $pos8 = "RegSetValueExA" ascii wide fullword
        $pos9 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0098 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0099 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0100 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "DeleteFileW" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos5 = "NtSetInformationFile" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "RegQueryValueExA" ascii wide fullword
        $pos8 = "RegSetValueExW" ascii wide fullword
        $pos9 = "ShellExecuteExW" ascii wide fullword
        $pos10 = "WSAStartup" ascii wide fullword
        $pos11 = "getsockname" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0101 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos5 = "LookupAccountSidW" ascii wide fullword
        $pos6 = "NtDelayExecution" ascii wide fullword
        $pos7 = "NtWriteFile" ascii wide fullword
        $pos8 = "RegSetValueExW" ascii wide fullword
        $pos9 = "RemoveDirectoryW" ascii wide fullword
        $pos10 = "ShellExecuteExW" ascii wide fullword
        $pos11 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0102 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0103 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtResumeThread" ascii wide fullword
        $pos7 = "NtSetInformationFile" ascii wide fullword
        $pos8 = "Process32FirstW" ascii wide fullword
        $pos9 = "RegQueryValueExA" ascii wide fullword
        $pos10 = "RegSetValueExW" ascii wide fullword
        $pos11 = "getsockname" ascii wide fullword
        $pos12 = "setsockopt" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0104 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "CryptExportKey" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "GetFileType" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtDeviceIoControlFile" ascii wide fullword
        $pos7 = "NtEnumerateValueKey" ascii wide fullword
        $pos8 = "NtProtectVirtualMemory" ascii wide fullword
        $pos9 = "NtQueryInformationFile" ascii wide fullword
        $pos10 = "NtReadFile" ascii wide fullword
        $pos11 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos12 = "SearchPathW" ascii wide fullword
        $pos13 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Lambda_d2_0105 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Lambda_d2_0106 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileType" ascii wide fullword
        $pos4 = "GetFileVersionInfoW" ascii wide fullword
        $pos5 = "GetNativeSystemInfo" ascii wide fullword
        $pos6 = "NtDeviceIoControlFile" ascii wide fullword
        $pos7 = "NtEnumerateKey" ascii wide fullword
        $pos8 = "NtEnumerateValueKey" ascii wide fullword
        $pos9 = "NtProtectVirtualMemory" ascii wide fullword
        $pos10 = "NtQueryInformationFile" ascii wide fullword
        $pos11 = "NtReadFile" ascii wide fullword
        $pos12 = "NtResumeThread" ascii wide fullword
        $pos13 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos14 = "SearchPathW" ascii wide fullword
        $pos15 = "SetFilePointerEx" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_maniriho_2023_Delta_d2_0107 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 44
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtTerminateProcess" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0108 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
        $neg1 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0109 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenKey" ascii wide fullword
        $neg1 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0110 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 105
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtFreeVirtualMemory" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0111 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos1 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos2 = "RegOpenKeyExW" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtClose" ascii wide fullword
        $neg1 = "NtCreateMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0112 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos1 = "LdrGetDllHandle" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtQuerySystemInformation" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $neg0 = "NtOpenKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0113 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetSystemMetrics" ascii wide fullword
        $pos2 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos3 = "NtFreeVirtualMemory" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0114 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 18
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetNativeSystemInfo" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0115 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtClose" ascii wide fullword
        $pos1 = "NtOpenKey" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtQueryValueKey" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0116 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Delta_d2_0117 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos1 = "NtClose" ascii wide fullword
        $pos2 = "NtOpenKey" ascii wide fullword
        $pos3 = "NtQueryValueKey" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0118 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetNativeSystemInfo" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtClose" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0119 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtClose" ascii wide fullword
        $pos1 = "NtOpenKey" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtQueryValueKey" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0120 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtCreateMutant" ascii wide fullword
        $pos4 = "NtOpenDirectoryObject" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0121 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetSystemDirectoryA" ascii wide fullword
        $pos2 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0122 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 52
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos3 = "NtClose" ascii wide fullword
        $pos4 = "NtCreateFile" ascii wide fullword
        $pos5 = "NtFreeVirtualMemory" ascii wide fullword
        $pos6 = "NtReadFile" ascii wide fullword
        $pos7 = "NtWriteFile" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0123 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "MessageBoxTimeoutA" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtOpenKey" ascii wide fullword
        $pos6 = "NtQueryValueKey" ascii wide fullword
        $pos7 = "NtTerminateProcess" ascii wide fullword
        $pos8 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtAllocateVirtualMemory" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0124 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 40
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "LdrGetDllHandle" ascii wide fullword
        $pos2 = "NtClose" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtOpenKey" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtQueryValueKey" ascii wide fullword
        $pos7 = "NtTerminateProcess" ascii wide fullword
        $pos8 = "Process32FirstW" ascii wide fullword
        $pos9 = "Process32NextW" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0125 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "LoadStringA" ascii wide fullword
        $pos2 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos3 = "NtClose" ascii wide fullword
        $pos4 = "NtCreateFile" ascii wide fullword
        $pos5 = "NtMapViewOfSection" ascii wide fullword
        $pos6 = "NtOpenKey" ascii wide fullword
        $pos7 = "NtProtectVirtualMemory" ascii wide fullword
        $pos8 = "NtQueryValueKey" ascii wide fullword
        $pos9 = "SetErrorMode" ascii wide fullword
        $pos10 = "__exception__" ascii wide fullword
        $neg0 = "FindResourceExW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0126 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtOpenKey" ascii wide fullword
        $pos7 = "NtProtectVirtualMemory" ascii wide fullword
        $pos8 = "NtQueryValueKey" ascii wide fullword
        $pos9 = "NtTerminateProcess" ascii wide fullword
        $pos10 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenKeyEx" ascii wide fullword
        $neg1 = "RegQueryValueExW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0127 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtFreeVirtualMemory" ascii wide fullword
        $pos7 = "NtQueryDirectoryFile" ascii wide fullword
        $pos8 = "NtReadFile" ascii wide fullword
        $pos9 = "NtSetInformationFile" ascii wide fullword
        $pos10 = "NtWriteFile" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0128 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetFileType" ascii wide fullword
        $pos2 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos3 = "NtClose" ascii wide fullword
        $pos4 = "NtCreateFile" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtFreeVirtualMemory" ascii wide fullword
        $pos7 = "NtQueryDirectoryFile" ascii wide fullword
        $pos8 = "NtReadFile" ascii wide fullword
        $pos9 = "NtWriteFile" ascii wide fullword
        $pos10 = "SetFilePointer" ascii wide fullword
        $pos11 = "WriteConsoleA" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0129 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtFreeVirtualMemory" ascii wide fullword
        $pos6 = "NtOpenKey" ascii wide fullword
        $pos7 = "NtProtectVirtualMemory" ascii wide fullword
        $pos8 = "NtQueryValueKey" ascii wide fullword
        $pos9 = "NtTerminateProcess" ascii wide fullword
        $pos10 = "SetErrorMode" ascii wide fullword
        $pos11 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0130 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "MessageBoxTimeoutW" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtOpenKey" ascii wide fullword
        $pos7 = "NtQueryValueKey" ascii wide fullword
        $pos8 = "NtReadFile" ascii wide fullword
        $pos9 = "NtTerminateProcess" ascii wide fullword
        $pos10 = "SetFilePointerEx" ascii wide fullword
        $pos11 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0131 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Delta_d2_0132 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 140
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtOpenKey" ascii wide fullword
        $pos7 = "NtProtectVirtualMemory" ascii wide fullword
        $pos8 = "NtQueryValueKey" ascii wide fullword
        $pos9 = "NtReadFile" ascii wide fullword
        $pos10 = "NtTerminateProcess" ascii wide fullword
        $pos11 = "NtWriteFile" ascii wide fullword
        $pos12 = "SetErrorMode" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0133 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtDelayExecution" ascii wide fullword
        $pos7 = "NtOpenDirectoryObject" ascii wide fullword
        $pos8 = "NtOpenKey" ascii wide fullword
        $pos9 = "NtProtectVirtualMemory" ascii wide fullword
        $pos10 = "NtQueryValueKey" ascii wide fullword
        $pos11 = "NtTerminateProcess" ascii wide fullword
        $pos12 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0134 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileAttributesW" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "MessageBoxTimeoutW" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtMapViewOfSection" ascii wide fullword
        $pos7 = "NtOpenKey" ascii wide fullword
        $pos8 = "NtQueryDirectoryFile" ascii wide fullword
        $pos9 = "NtQueryValueKey" ascii wide fullword
        $pos10 = "NtTerminateProcess" ascii wide fullword
        $pos11 = "SetErrorMode" ascii wide fullword
        $pos12 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0135 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "DeleteFileW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileSize" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtClose" ascii wide fullword
        $pos6 = "NtCreateFile" ascii wide fullword
        $pos7 = "NtCreateMutant" ascii wide fullword
        $pos8 = "NtFreeVirtualMemory" ascii wide fullword
        $pos9 = "NtOpenDirectoryObject" ascii wide fullword
        $pos10 = "NtQueryDirectoryFile" ascii wide fullword
        $pos11 = "NtReadFile" ascii wide fullword
        $pos12 = "NtWriteFile" ascii wide fullword
        $pos13 = "RegOpenKeyExA" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0136 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "DrawTextExW" ascii wide fullword
        $pos1 = "EnumWindows" ascii wide fullword
        $pos2 = "FindResourceExW" ascii wide fullword
        $pos3 = "GetSystemDirectoryW" ascii wide fullword
        $pos4 = "GetSystemMetrics" ascii wide fullword
        $pos5 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos6 = "LdrGetDllHandle" ascii wide fullword
        $pos7 = "MessageBoxTimeoutW" ascii wide fullword
        $pos8 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos9 = "NtClose" ascii wide fullword
        $pos10 = "NtOpenKey" ascii wide fullword
        $pos11 = "NtQueryValueKey" ascii wide fullword
        $pos12 = "NtTerminateProcess" ascii wide fullword
        $pos13 = "RegOpenKeyExW" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0137 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetSystemMetrics" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "IsDebuggerPresent" ascii wide fullword
        $pos3 = "LdrGetDllHandle" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtClose" ascii wide fullword
        $pos6 = "NtCreateFile" ascii wide fullword
        $pos7 = "NtFreeVirtualMemory" ascii wide fullword
        $pos8 = "NtMapViewOfSection" ascii wide fullword
        $pos9 = "NtOpenKey" ascii wide fullword
        $pos10 = "NtProtectVirtualMemory" ascii wide fullword
        $pos11 = "NtQueryValueKey" ascii wide fullword
        $pos12 = "NtTerminateProcess" ascii wide fullword
        $pos13 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
        $neg1 = "LookupAccountSidW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0138 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "FindResourceW" ascii wide fullword
        $pos2 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos3 = "LdrGetDllHandle" ascii wide fullword
        $pos4 = "MessageBoxTimeoutW" ascii wide fullword
        $pos5 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos6 = "NtClose" ascii wide fullword
        $pos7 = "NtFreeVirtualMemory" ascii wide fullword
        $pos8 = "NtOpenKey" ascii wide fullword
        $pos9 = "NtQueryValueKey" ascii wide fullword
        $pos10 = "NtTerminateProcess" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $pos12 = "OleInitialize" ascii wide fullword
        $pos13 = "SetErrorMode" ascii wide fullword
        $pos14 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0139 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtFreeVirtualMemory" ascii wide fullword
        $pos7 = "NtMapViewOfSection" ascii wide fullword
        $pos8 = "NtOpenDirectoryObject" ascii wide fullword
        $pos9 = "NtOpenKey" ascii wide fullword
        $pos10 = "NtProtectVirtualMemory" ascii wide fullword
        $pos11 = "NtQueryValueKey" ascii wide fullword
        $pos12 = "NtTerminateProcess" ascii wide fullword
        $pos13 = "SetErrorMode" ascii wide fullword
        $pos14 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0140 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetFileType" ascii wide fullword
        $pos4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos5 = "LdrGetDllHandle" ascii wide fullword
        $pos6 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos7 = "NtClose" ascii wide fullword
        $pos8 = "NtDelayExecution" ascii wide fullword
        $pos9 = "NtOpenKey" ascii wide fullword
        $pos10 = "NtQueryValueKey" ascii wide fullword
        $pos11 = "RegOpenKeyExW" ascii wide fullword
        $pos12 = "RegQueryValueExW" ascii wide fullword
        $pos13 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos14 = "WriteConsoleA" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0141 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos4 = "GetTempPathW" ascii wide fullword
        $pos5 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos6 = "NtClose" ascii wide fullword
        $pos7 = "NtCreateFile" ascii wide fullword
        $pos8 = "NtCreateMutant" ascii wide fullword
        $pos9 = "NtFreeVirtualMemory" ascii wide fullword
        $pos10 = "NtOpenDirectoryObject" ascii wide fullword
        $pos11 = "NtOpenMutant" ascii wide fullword
        $pos12 = "NtWriteFile" ascii wide fullword
        $pos13 = "Process32FirstW" ascii wide fullword
        $pos14 = "Process32NextW" ascii wide fullword
        $pos15 = "SetErrorMode" ascii wide fullword
        $neg0 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0142 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 18
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "GetBestInterfaceEx" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtDeviceIoControlFile" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtFreeVirtualMemory" ascii wide fullword
        $pos9 = "NtProtectVirtualMemory" ascii wide fullword
        $pos10 = "NtReadFile" ascii wide fullword
        $pos11 = "SetFilePointer" ascii wide fullword
        $pos12 = "WSAStartup" ascii wide fullword
        $pos13 = "closesocket" ascii wide fullword
        $pos14 = "setsockopt" ascii wide fullword
        $pos15 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0143 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos4 = "NtClose" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtDeviceIoControlFile" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtOpenKey" ascii wide fullword
        $pos9 = "NtProtectVirtualMemory" ascii wide fullword
        $pos10 = "NtQueryValueKey" ascii wide fullword
        $pos11 = "NtTerminateProcess" ascii wide fullword
        $pos12 = "NtUnmapViewOfSection" ascii wide fullword
        $pos13 = "NtWriteFile" ascii wide fullword
        $pos14 = "WSAStartup" ascii wide fullword
        $pos15 = "closesocket" ascii wide fullword
        $pos16 = "setsockopt" ascii wide fullword
        $pos17 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0144 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateToolhelp32Snapshot" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "LdrGetDllHandle" ascii wide fullword
        $pos4 = "LookupPrivilegeValueW" ascii wide fullword
        $pos5 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos6 = "NtClose" ascii wide fullword
        $pos7 = "NtCreateFile" ascii wide fullword
        $pos8 = "NtFreeVirtualMemory" ascii wide fullword
        $pos9 = "NtOpenDirectoryObject" ascii wide fullword
        $pos10 = "NtOpenMutant" ascii wide fullword
        $pos11 = "NtProtectVirtualMemory" ascii wide fullword
        $pos12 = "NtQueryInformationFile" ascii wide fullword
        $pos13 = "NtResumeThread" ascii wide fullword
        $pos14 = "NtTerminateProcess" ascii wide fullword
        $pos15 = "NtUnmapViewOfSection" ascii wide fullword
        $pos16 = "NtWriteFile" ascii wide fullword
        $pos17 = "RegOpenKeyExA" ascii wide fullword
        $pos18 = "RegQueryValueExA" ascii wide fullword
        $pos19 = "__exception__" ascii wide fullword
        $neg0 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0145 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CopyFileA" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileAttributesW" ascii wide fullword
        $pos4 = "GetFileSize" ascii wide fullword
        $pos5 = "GetFileType" ascii wide fullword
        $pos6 = "GetSystemDirectoryA" ascii wide fullword
        $pos7 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos8 = "NtClose" ascii wide fullword
        $pos9 = "NtCreateFile" ascii wide fullword
        $pos10 = "NtCreateMutant" ascii wide fullword
        $pos11 = "NtFreeVirtualMemory" ascii wide fullword
        $pos12 = "NtQueryDirectoryFile" ascii wide fullword
        $pos13 = "NtQueryValueKey" ascii wide fullword
        $pos14 = "NtReadFile" ascii wide fullword
        $pos15 = "NtSetValueKey" ascii wide fullword
        $pos16 = "NtWriteFile" ascii wide fullword
        $pos17 = "RegOpenKeyExA" ascii wide fullword
        $pos18 = "RegQueryValueExA" ascii wide fullword
        $pos19 = "SetFilePointer" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0146 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "GetFileAttributesW" ascii wide fullword
        $pos4 = "GetFileSize" ascii wide fullword
        $pos5 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos6 = "GetTempPathW" ascii wide fullword
        $pos7 = "GetUserNameA" ascii wide fullword
        $pos8 = "LdrGetDllHandle" ascii wide fullword
        $pos9 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos10 = "NtClose" ascii wide fullword
        $pos11 = "NtCreateFile" ascii wide fullword
        $pos12 = "NtDuplicateObject" ascii wide fullword
        $pos13 = "NtFreeVirtualMemory" ascii wide fullword
        $pos14 = "NtOpenKey" ascii wide fullword
        $pos15 = "NtQueryValueKey" ascii wide fullword
        $pos16 = "NtReadFile" ascii wide fullword
        $pos17 = "NtResumeThread" ascii wide fullword
        $pos18 = "NtTerminateProcess" ascii wide fullword
        $pos19 = "NtWriteFile" ascii wide fullword
        $pos20 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0147 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileType" ascii wide fullword
        $pos1 = "GetSystemDirectoryW" ascii wide fullword
        $pos2 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos3 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos4 = "LdrGetDllHandle" ascii wide fullword
        $pos5 = "NtClose" ascii wide fullword
        $pos6 = "NtDeviceIoControlFile" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtMapViewOfSection" ascii wide fullword
        $pos9 = "NtOpenKey" ascii wide fullword
        $pos10 = "NtOpenKeyEx" ascii wide fullword
        $pos11 = "NtOpenSection" ascii wide fullword
        $pos12 = "NtProtectVirtualMemory" ascii wide fullword
        $pos13 = "NtQuerySystemInformation" ascii wide fullword
        $pos14 = "NtQueryValueKey" ascii wide fullword
        $pos15 = "NtResumeThread" ascii wide fullword
        $pos16 = "NtSetInformationFile" ascii wide fullword
        $pos17 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos18 = "WSAStartup" ascii wide fullword
        $pos19 = "WriteConsoleA" ascii wide fullword
        $pos20 = "getsockname" ascii wide fullword
        $pos21 = "setsockopt" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0148 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetFileSize" ascii wide fullword
        $pos4 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos5 = "GetFileVersionInfoW" ascii wide fullword
        $pos6 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos7 = "GetTempPathW" ascii wide fullword
        $pos8 = "LdrGetDllHandle" ascii wide fullword
        $pos9 = "MessageBoxTimeoutW" ascii wide fullword
        $pos10 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos11 = "NtClose" ascii wide fullword
        $pos12 = "NtCreateFile" ascii wide fullword
        $pos13 = "NtFreeVirtualMemory" ascii wide fullword
        $pos14 = "NtOpenKey" ascii wide fullword
        $pos15 = "NtQueryValueKey" ascii wide fullword
        $pos16 = "NtReadFile" ascii wide fullword
        $pos17 = "NtTerminateProcess" ascii wide fullword
        $pos18 = "NtUnmapViewOfSection" ascii wide fullword
        $pos19 = "RegOpenKeyExW" ascii wide fullword
        $pos20 = "SetErrorMode" ascii wide fullword
        $pos21 = "SetFilePointer" ascii wide fullword
        $pos22 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0149 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetFileSize" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "GetUserNameA" ascii wide fullword
        $pos4 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos5 = "NtClose" ascii wide fullword
        $pos6 = "NtCreateFile" ascii wide fullword
        $pos7 = "NtDeviceIoControlFile" ascii wide fullword
        $pos8 = "NtDuplicateObject" ascii wide fullword
        $pos9 = "NtFreeVirtualMemory" ascii wide fullword
        $pos10 = "NtQueryInformationFile" ascii wide fullword
        $pos11 = "NtReadFile" ascii wide fullword
        $pos12 = "NtWriteFile" ascii wide fullword
        $pos13 = "RegCreateKeyExA" ascii wide fullword
        $pos14 = "RegCreateKeyExW" ascii wide fullword
        $pos15 = "RegOpenKeyExA" ascii wide fullword
        $pos16 = "RegOpenKeyExW" ascii wide fullword
        $pos17 = "RegQueryValueExA" ascii wide fullword
        $pos18 = "RegQueryValueExW" ascii wide fullword
        $pos19 = "RegSetValueExA" ascii wide fullword
        $pos20 = "WSAStartup" ascii wide fullword
        $pos21 = "setsockopt" ascii wide fullword
        $pos22 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0150 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 14
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "GetFileSize" ascii wide fullword
        $pos5 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos6 = "LdrGetDllHandle" ascii wide fullword
        $pos7 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos8 = "NtClose" ascii wide fullword
        $pos9 = "NtCreateFile" ascii wide fullword
        $pos10 = "NtCreateMutant" ascii wide fullword
        $pos11 = "NtFreeVirtualMemory" ascii wide fullword
        $pos12 = "NtOpenDirectoryObject" ascii wide fullword
        $pos13 = "NtOpenKey" ascii wide fullword
        $pos14 = "NtProtectVirtualMemory" ascii wide fullword
        $pos15 = "NtQueryDirectoryFile" ascii wide fullword
        $pos16 = "NtQueryValueKey" ascii wide fullword
        $pos17 = "NtReadFile" ascii wide fullword
        $pos18 = "NtTerminateProcess" ascii wide fullword
        $pos19 = "NtWriteFile" ascii wide fullword
        $pos20 = "RegCreateKeyExW" ascii wide fullword
        $pos21 = "RegSetValueExW" ascii wide fullword
        $pos22 = "SetFilePointer" ascii wide fullword
        $pos23 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0151 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "DrawTextExW" ascii wide fullword
        $pos3 = "FindResourceA" ascii wide fullword
        $pos4 = "FindResourceExW" ascii wide fullword
        $pos5 = "GetCursorPos" ascii wide fullword
        $pos6 = "GetForegroundWindow" ascii wide fullword
        $pos7 = "GetSystemDirectoryW" ascii wide fullword
        $pos8 = "GetSystemMetrics" ascii wide fullword
        $pos9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos10 = "LdrGetDllHandle" ascii wide fullword
        $pos11 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos12 = "NtClose" ascii wide fullword
        $pos13 = "NtCreateFile" ascii wide fullword
        $pos14 = "NtFreeVirtualMemory" ascii wide fullword
        $pos15 = "NtMapViewOfSection" ascii wide fullword
        $pos16 = "NtOpenKey" ascii wide fullword
        $pos17 = "NtOpenMutant" ascii wide fullword
        $pos18 = "NtOpenSection" ascii wide fullword
        $pos19 = "NtQueryValueKey" ascii wide fullword
        $pos20 = "RegOpenKeyExW" ascii wide fullword
        $pos21 = "RegQueryValueExW" ascii wide fullword
        $pos22 = "SetErrorMode" ascii wide fullword
        $pos23 = "SetWindowsHookExA" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0152 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "CreateDirectoryW" ascii wide fullword
        $pos3 = "CreateThread" ascii wide fullword
        $pos4 = "GetFileAttributesW" ascii wide fullword
        $pos5 = "GetSystemMetrics" ascii wide fullword
        $pos6 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos7 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos8 = "IsDebuggerPresent" ascii wide fullword
        $pos9 = "LdrGetDllHandle" ascii wide fullword
        $pos10 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos11 = "NtClose" ascii wide fullword
        $pos12 = "NtCreateFile" ascii wide fullword
        $pos13 = "NtFreeVirtualMemory" ascii wide fullword
        $pos14 = "NtMapViewOfSection" ascii wide fullword
        $pos15 = "NtOpenKey" ascii wide fullword
        $pos16 = "NtQueryValueKey" ascii wide fullword
        $pos17 = "NtReadFile" ascii wide fullword
        $pos18 = "NtTerminateProcess" ascii wide fullword
        $pos19 = "NtUnmapViewOfSection" ascii wide fullword
        $pos20 = "NtWriteFile" ascii wide fullword
        $pos21 = "SetFileAttributesW" ascii wide fullword
        $pos22 = "SetFilePointer" ascii wide fullword
        $pos23 = "SetFileTime" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0153 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetAdaptersAddresses" ascii wide fullword
        $pos1 = "GetBestInterfaceEx" ascii wide fullword
        $pos2 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos3 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos4 = "LdrGetDllHandle" ascii wide fullword
        $pos5 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos6 = "NtClose" ascii wide fullword
        $pos7 = "NtDeviceIoControlFile" ascii wide fullword
        $pos8 = "NtDuplicateObject" ascii wide fullword
        $pos9 = "NtFreeVirtualMemory" ascii wide fullword
        $pos10 = "NtOpenKey" ascii wide fullword
        $pos11 = "NtQuerySystemInformation" ascii wide fullword
        $pos12 = "NtQueryValueKey" ascii wide fullword
        $pos13 = "NtResumeThread" ascii wide fullword
        $pos14 = "NtTerminateProcess" ascii wide fullword
        $pos15 = "NtWriteFile" ascii wide fullword
        $pos16 = "RegCreateKeyExW" ascii wide fullword
        $pos17 = "RegOpenKeyExA" ascii wide fullword
        $pos18 = "RegOpenKeyExW" ascii wide fullword
        $pos19 = "RegQueryValueExA" ascii wide fullword
        $pos20 = "RegQueryValueExW" ascii wide fullword
        $pos21 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos22 = "WSAStartup" ascii wide fullword
        $pos23 = "closesocket" ascii wide fullword
        $pos24 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0154 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 20
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindResourceExW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileType" ascii wide fullword
        $pos3 = "GetSystemMetrics" ascii wide fullword
        $pos4 = "LdrGetDllHandle" ascii wide fullword
        $pos5 = "LoadStringA" ascii wide fullword
        $pos6 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos7 = "NtClose" ascii wide fullword
        $pos8 = "NtCreateFile" ascii wide fullword
        $pos9 = "NtDelayExecution" ascii wide fullword
        $pos10 = "NtFreeVirtualMemory" ascii wide fullword
        $pos11 = "NtMapViewOfSection" ascii wide fullword
        $pos12 = "NtOpenKey" ascii wide fullword
        $pos13 = "NtOpenSection" ascii wide fullword
        $pos14 = "NtProtectVirtualMemory" ascii wide fullword
        $pos15 = "NtQueryValueKey" ascii wide fullword
        $pos16 = "NtReadFile" ascii wide fullword
        $pos17 = "OleInitialize" ascii wide fullword
        $pos18 = "RegOpenKeyExA" ascii wide fullword
        $pos19 = "RegOpenKeyExW" ascii wide fullword
        $pos20 = "RegQueryValueExW" ascii wide fullword
        $pos21 = "SearchPathW" ascii wide fullword
        $pos22 = "SetErrorMode" ascii wide fullword
        $pos23 = "SetFilePointer" ascii wide fullword
        $pos24 = "SetWindowsHookExA" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0155 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "DrawTextExA" ascii wide fullword
        $pos2 = "DrawTextExW" ascii wide fullword
        $pos3 = "FindResourceA" ascii wide fullword
        $pos4 = "FindResourceExW" ascii wide fullword
        $pos5 = "GetCursorPos" ascii wide fullword
        $pos6 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos7 = "GetFileVersionInfoW" ascii wide fullword
        $pos8 = "GetKeyState" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemMetrics" ascii wide fullword
        $pos11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos12 = "LdrGetDllHandle" ascii wide fullword
        $pos13 = "LoadStringA" ascii wide fullword
        $pos14 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos15 = "NtClose" ascii wide fullword
        $pos16 = "NtCreateFile" ascii wide fullword
        $pos17 = "NtCreateMutant" ascii wide fullword
        $pos18 = "NtFreeVirtualMemory" ascii wide fullword
        $pos19 = "NtMapViewOfSection" ascii wide fullword
        $pos20 = "NtOpenKey" ascii wide fullword
        $pos21 = "NtOpenMutant" ascii wide fullword
        $pos22 = "NtQueryValueKey" ascii wide fullword
        $pos23 = "RegOpenKeyExA" ascii wide fullword
        $pos24 = "RegOpenKeyExW" ascii wide fullword
        $pos25 = "RegQueryValueExW" ascii wide fullword
        $neg0 = "GetSystemTimeAsFileTime" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0156 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "GetFileSize" ascii wide fullword
        $pos5 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos6 = "LdrGetDllHandle" ascii wide fullword
        $pos7 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos8 = "NtClose" ascii wide fullword
        $pos9 = "NtCreateFile" ascii wide fullword
        $pos10 = "NtCreateMutant" ascii wide fullword
        $pos11 = "NtDuplicateObject" ascii wide fullword
        $pos12 = "NtFreeVirtualMemory" ascii wide fullword
        $pos13 = "NtOpenDirectoryObject" ascii wide fullword
        $pos14 = "NtOpenKey" ascii wide fullword
        $pos15 = "NtQueryDirectoryFile" ascii wide fullword
        $pos16 = "NtQuerySystemInformation" ascii wide fullword
        $pos17 = "NtQueryValueKey" ascii wide fullword
        $pos18 = "NtReadFile" ascii wide fullword
        $pos19 = "NtResumeThread" ascii wide fullword
        $pos20 = "NtTerminateProcess" ascii wide fullword
        $pos21 = "NtWriteFile" ascii wide fullword
        $pos22 = "RegCreateKeyExW" ascii wide fullword
        $pos23 = "RegOpenKeyExW" ascii wide fullword
        $pos24 = "RegSetValueExW" ascii wide fullword
        $pos25 = "SetFilePointer" ascii wide fullword
        $pos26 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0157 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CoInitializeSecurity" ascii wide fullword
        $pos3 = "CreateDirectoryW" ascii wide fullword
        $pos4 = "DrawTextExW" ascii wide fullword
        $pos5 = "FindResourceExW" ascii wide fullword
        $pos6 = "GetFileSize" ascii wide fullword
        $pos7 = "GetSystemDirectoryW" ascii wide fullword
        $pos8 = "GetSystemMetrics" ascii wide fullword
        $pos9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos10 = "IsDebuggerPresent" ascii wide fullword
        $pos11 = "LdrGetDllHandle" ascii wide fullword
        $pos12 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos13 = "NtClose" ascii wide fullword
        $pos14 = "NtCreateFile" ascii wide fullword
        $pos15 = "NtFreeVirtualMemory" ascii wide fullword
        $pos16 = "NtMapViewOfSection" ascii wide fullword
        $pos17 = "NtOpenDirectoryObject" ascii wide fullword
        $pos18 = "NtOpenKey" ascii wide fullword
        $pos19 = "NtQueryValueKey" ascii wide fullword
        $pos20 = "NtReadFile" ascii wide fullword
        $pos21 = "NtTerminateProcess" ascii wide fullword
        $pos22 = "NtUnmapViewOfSection" ascii wide fullword
        $pos23 = "NtWriteFile" ascii wide fullword
        $pos24 = "RegOpenKeyExA" ascii wide fullword
        $pos25 = "RegOpenKeyExW" ascii wide fullword
        $pos26 = "RegQueryValueExW" ascii wide fullword
        $pos27 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0158 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetFileSize" ascii wide fullword
        $pos4 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos5 = "GetFileVersionInfoW" ascii wide fullword
        $pos6 = "GetSystemDirectoryW" ascii wide fullword
        $pos7 = "GetSystemMetrics" ascii wide fullword
        $pos8 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos9 = "GetTempPathW" ascii wide fullword
        $pos10 = "LdrGetDllHandle" ascii wide fullword
        $pos11 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos12 = "NtClose" ascii wide fullword
        $pos13 = "NtCreateFile" ascii wide fullword
        $pos14 = "NtFreeVirtualMemory" ascii wide fullword
        $pos15 = "NtMapViewOfSection" ascii wide fullword
        $pos16 = "NtOpenKey" ascii wide fullword
        $pos17 = "NtProtectVirtualMemory" ascii wide fullword
        $pos18 = "NtQueryValueKey" ascii wide fullword
        $pos19 = "NtTerminateProcess" ascii wide fullword
        $pos20 = "NtUnmapViewOfSection" ascii wide fullword
        $pos21 = "NtWriteFile" ascii wide fullword
        $pos22 = "RegOpenKeyExA" ascii wide fullword
        $pos23 = "RegOpenKeyExW" ascii wide fullword
        $pos24 = "RegQueryValueExA" ascii wide fullword
        $pos25 = "RegQueryValueExW" ascii wide fullword
        $pos26 = "SetFilePointer" ascii wide fullword
        $pos27 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0159 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "DrawTextExW" ascii wide fullword
        $pos3 = "FindResourceA" ascii wide fullword
        $pos4 = "FindResourceExW" ascii wide fullword
        $pos5 = "FindWindowW" ascii wide fullword
        $pos6 = "GetCursorPos" ascii wide fullword
        $pos7 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos8 = "GetFileVersionInfoW" ascii wide fullword
        $pos9 = "GetKeyState" ascii wide fullword
        $pos10 = "GetKeyboardState" ascii wide fullword
        $pos11 = "GetSystemDirectoryW" ascii wide fullword
        $pos12 = "GetSystemMetrics" ascii wide fullword
        $pos13 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos14 = "LdrGetDllHandle" ascii wide fullword
        $pos15 = "LoadStringA" ascii wide fullword
        $pos16 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos17 = "NtClose" ascii wide fullword
        $pos18 = "NtCreateFile" ascii wide fullword
        $pos19 = "NtMapViewOfSection" ascii wide fullword
        $pos20 = "NtOpenKey" ascii wide fullword
        $pos21 = "NtOpenMutant" ascii wide fullword
        $pos22 = "NtProtectVirtualMemory" ascii wide fullword
        $pos23 = "NtQueryValueKey" ascii wide fullword
        $pos24 = "RegOpenKeyExA" ascii wide fullword
        $pos25 = "RegOpenKeyExW" ascii wide fullword
        $pos26 = "RegQueryValueExA" ascii wide fullword
        $pos27 = "RegQueryValueExW" ascii wide fullword
        $neg0 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0160 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CoInitializeSecurity" ascii wide fullword
        $pos3 = "CreateDirectoryW" ascii wide fullword
        $pos4 = "DrawTextExW" ascii wide fullword
        $pos5 = "FindResourceExA" ascii wide fullword
        $pos6 = "FindResourceExW" ascii wide fullword
        $pos7 = "GetFileSize" ascii wide fullword
        $pos8 = "GetSystemDirectoryW" ascii wide fullword
        $pos9 = "GetSystemMetrics" ascii wide fullword
        $pos10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos11 = "IsDebuggerPresent" ascii wide fullword
        $pos12 = "LdrGetDllHandle" ascii wide fullword
        $pos13 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos14 = "NtClose" ascii wide fullword
        $pos15 = "NtCreateFile" ascii wide fullword
        $pos16 = "NtFreeVirtualMemory" ascii wide fullword
        $pos17 = "NtMapViewOfSection" ascii wide fullword
        $pos18 = "NtOpenKey" ascii wide fullword
        $pos19 = "NtProtectVirtualMemory" ascii wide fullword
        $pos20 = "NtQueryValueKey" ascii wide fullword
        $pos21 = "NtReadFile" ascii wide fullword
        $pos22 = "NtTerminateProcess" ascii wide fullword
        $pos23 = "NtUnmapViewOfSection" ascii wide fullword
        $pos24 = "NtWriteFile" ascii wide fullword
        $pos25 = "RegOpenKeyExA" ascii wide fullword
        $pos26 = "RegOpenKeyExW" ascii wide fullword
        $pos27 = "RegQueryValueExW" ascii wide fullword
        $pos28 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0161 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "FindResourceA" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetFileSize" ascii wide fullword
        $pos4 = "GetSystemDirectoryA" ascii wide fullword
        $pos5 = "GetSystemDirectoryW" ascii wide fullword
        $pos6 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos7 = "LdrGetDllHandle" ascii wide fullword
        $pos8 = "MessageBoxTimeoutW" ascii wide fullword
        $pos9 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos10 = "NtClose" ascii wide fullword
        $pos11 = "NtCreateFile" ascii wide fullword
        $pos12 = "NtCreateMutant" ascii wide fullword
        $pos13 = "NtDuplicateObject" ascii wide fullword
        $pos14 = "NtFreeVirtualMemory" ascii wide fullword
        $pos15 = "NtMapViewOfSection" ascii wide fullword
        $pos16 = "NtOpenKey" ascii wide fullword
        $pos17 = "NtOpenKeyEx" ascii wide fullword
        $pos18 = "NtQueryDirectoryFile" ascii wide fullword
        $pos19 = "NtQueryInformationFile" ascii wide fullword
        $pos20 = "NtQueryKey" ascii wide fullword
        $pos21 = "NtQuerySystemInformation" ascii wide fullword
        $pos22 = "NtQueryValueKey" ascii wide fullword
        $pos23 = "NtReadFile" ascii wide fullword
        $pos24 = "NtTerminateProcess" ascii wide fullword
        $pos25 = "NtUnmapViewOfSection" ascii wide fullword
        $pos26 = "SetErrorMode" ascii wide fullword
        $pos27 = "SetFilePointer" ascii wide fullword
        $pos28 = "UuidCreate" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0162 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "DeleteFileW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "GetSystemDirectoryW" ascii wide fullword
        $pos5 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos6 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos7 = "GetTempPathW" ascii wide fullword
        $pos8 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos9 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos10 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos11 = "LdrGetDllHandle" ascii wide fullword
        $pos12 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos13 = "NtClose" ascii wide fullword
        $pos14 = "NtCreateFile" ascii wide fullword
        $pos15 = "NtCreateMutant" ascii wide fullword
        $pos16 = "NtDelayExecution" ascii wide fullword
        $pos17 = "NtDuplicateObject" ascii wide fullword
        $pos18 = "NtMapViewOfSection" ascii wide fullword
        $pos19 = "NtOpenKey" ascii wide fullword
        $pos20 = "NtOpenKeyEx" ascii wide fullword
        $pos21 = "NtProtectVirtualMemory" ascii wide fullword
        $pos22 = "NtQuerySystemInformation" ascii wide fullword
        $pos23 = "NtQueryValueKey" ascii wide fullword
        $pos24 = "NtReadFile" ascii wide fullword
        $pos25 = "NtTerminateProcess" ascii wide fullword
        $pos26 = "NtUnmapViewOfSection" ascii wide fullword
        $pos27 = "NtWriteFile" ascii wide fullword
        $pos28 = "ShellExecuteExW" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0163 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "DrawTextExW" ascii wide fullword
        $pos3 = "EnumWindows" ascii wide fullword
        $pos4 = "FindFirstFileExW" ascii wide fullword
        $pos5 = "FindResourceExW" ascii wide fullword
        $pos6 = "FindResourceW" ascii wide fullword
        $pos7 = "FindWindowW" ascii wide fullword
        $pos8 = "GetForegroundWindow" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemMetrics" ascii wide fullword
        $pos11 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos12 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos13 = "LdrGetDllHandle" ascii wide fullword
        $pos14 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos15 = "NtClose" ascii wide fullword
        $pos16 = "NtCreateFile" ascii wide fullword
        $pos17 = "NtFreeVirtualMemory" ascii wide fullword
        $pos18 = "NtMapViewOfSection" ascii wide fullword
        $pos19 = "NtOpenKey" ascii wide fullword
        $pos20 = "NtOpenMutant" ascii wide fullword
        $pos21 = "NtOpenSection" ascii wide fullword
        $pos22 = "NtQueryValueKey" ascii wide fullword
        $pos23 = "NtUnmapViewOfSection" ascii wide fullword
        $pos24 = "OleInitialize" ascii wide fullword
        $pos25 = "RegOpenKeyExW" ascii wide fullword
        $pos26 = "RegQueryValueExW" ascii wide fullword
        $pos27 = "SetErrorMode" ascii wide fullword
        $pos28 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "GetKeyState" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0164 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "DrawTextExW" ascii wide fullword
        $pos2 = "FindResourceExW" ascii wide fullword
        $pos3 = "FindResourceW" ascii wide fullword
        $pos4 = "GetFileSize" ascii wide fullword
        $pos5 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos6 = "GetFileVersionInfoW" ascii wide fullword
        $pos7 = "GetForegroundWindow" ascii wide fullword
        $pos8 = "GetSystemDirectoryW" ascii wide fullword
        $pos9 = "GetSystemMetrics" ascii wide fullword
        $pos10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos12 = "IsDebuggerPresent" ascii wide fullword
        $pos13 = "LdrGetDllHandle" ascii wide fullword
        $pos14 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos15 = "NtClose" ascii wide fullword
        $pos16 = "NtCreateFile" ascii wide fullword
        $pos17 = "NtFreeVirtualMemory" ascii wide fullword
        $pos18 = "NtMapViewOfSection" ascii wide fullword
        $pos19 = "NtOpenDirectoryObject" ascii wide fullword
        $pos20 = "NtOpenKey" ascii wide fullword
        $pos21 = "NtOpenMutant" ascii wide fullword
        $pos22 = "NtQueryInformationFile" ascii wide fullword
        $pos23 = "NtQueryValueKey" ascii wide fullword
        $pos24 = "NtTerminateProcess" ascii wide fullword
        $pos25 = "RegCreateKeyExW" ascii wide fullword
        $pos26 = "RegOpenKeyExW" ascii wide fullword
        $pos27 = "RegQueryValueExW" ascii wide fullword
        $pos28 = "RegSetValueExW" ascii wide fullword
        $neg0 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0165 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "FindResourceA" ascii wide fullword
        $pos4 = "FindResourceExW" ascii wide fullword
        $pos5 = "GetCursorPos" ascii wide fullword
        $pos6 = "GetFileSize" ascii wide fullword
        $pos7 = "GetFileType" ascii wide fullword
        $pos8 = "GetForegroundWindow" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemMetrics" ascii wide fullword
        $pos11 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos12 = "LdrGetDllHandle" ascii wide fullword
        $pos13 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos14 = "NtClose" ascii wide fullword
        $pos15 = "NtCreateFile" ascii wide fullword
        $pos16 = "NtFreeVirtualMemory" ascii wide fullword
        $pos17 = "NtOpenKey" ascii wide fullword
        $pos18 = "NtOpenMutant" ascii wide fullword
        $pos19 = "NtQuerySystemInformation" ascii wide fullword
        $pos20 = "NtQueryValueKey" ascii wide fullword
        $pos21 = "NtReadFile" ascii wide fullword
        $pos22 = "NtWriteFile" ascii wide fullword
        $pos23 = "RegOpenKeyExA" ascii wide fullword
        $pos24 = "RegOpenKeyExW" ascii wide fullword
        $pos25 = "RegQueryValueExW" ascii wide fullword
        $pos26 = "SetErrorMode" ascii wide fullword
        $pos27 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos28 = "SetWindowsHookExA" ascii wide fullword
        $pos29 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0166 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "CreateProcessInternalW" ascii wide fullword
        $pos3 = "DeleteFileW" ascii wide fullword
        $pos4 = "FindFirstFileExW" ascii wide fullword
        $pos5 = "FindResourceW" ascii wide fullword
        $pos6 = "GetFileAttributesW" ascii wide fullword
        $pos7 = "GetFileType" ascii wide fullword
        $pos8 = "GetNativeSystemInfo" ascii wide fullword
        $pos9 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos10 = "GetTempPathW" ascii wide fullword
        $pos11 = "LdrGetDllHandle" ascii wide fullword
        $pos12 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos13 = "NtClose" ascii wide fullword
        $pos14 = "NtCreateFile" ascii wide fullword
        $pos15 = "NtCreateMutant" ascii wide fullword
        $pos16 = "NtDelayExecution" ascii wide fullword
        $pos17 = "NtFreeVirtualMemory" ascii wide fullword
        $pos18 = "NtMapViewOfSection" ascii wide fullword
        $pos19 = "NtOpenKey" ascii wide fullword
        $pos20 = "NtOpenKeyEx" ascii wide fullword
        $pos21 = "NtQueryDirectoryFile" ascii wide fullword
        $pos22 = "NtQueryInformationFile" ascii wide fullword
        $pos23 = "NtQueryKey" ascii wide fullword
        $pos24 = "NtQueryValueKey" ascii wide fullword
        $pos25 = "NtReadFile" ascii wide fullword
        $pos26 = "NtWriteFile" ascii wide fullword
        $pos27 = "SetErrorMode" ascii wide fullword
        $pos28 = "SetFilePointer" ascii wide fullword
        $pos29 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0167 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "DrawTextExA" ascii wide fullword
        $pos3 = "DrawTextExW" ascii wide fullword
        $pos4 = "FindResourceA" ascii wide fullword
        $pos5 = "FindResourceExW" ascii wide fullword
        $pos6 = "GetCursorPos" ascii wide fullword
        $pos7 = "GetFileType" ascii wide fullword
        $pos8 = "GetForegroundWindow" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemMetrics" ascii wide fullword
        $pos11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos12 = "LdrGetDllHandle" ascii wide fullword
        $pos13 = "LoadStringA" ascii wide fullword
        $pos14 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos15 = "NtClose" ascii wide fullword
        $pos16 = "NtCreateFile" ascii wide fullword
        $pos17 = "NtFreeVirtualMemory" ascii wide fullword
        $pos18 = "NtMapViewOfSection" ascii wide fullword
        $pos19 = "NtOpenKey" ascii wide fullword
        $pos20 = "NtOpenMutant" ascii wide fullword
        $pos21 = "NtQueryInformationFile" ascii wide fullword
        $pos22 = "NtQueryValueKey" ascii wide fullword
        $pos23 = "NtReadFile" ascii wide fullword
        $pos24 = "NtResumeThread" ascii wide fullword
        $pos25 = "RegOpenKeyExW" ascii wide fullword
        $pos26 = "RegQueryValueExW" ascii wide fullword
        $pos27 = "SetErrorMode" ascii wide fullword
        $pos28 = "SetFilePointer" ascii wide fullword
        $pos29 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos30 = "SetWindowsHookExA" ascii wide fullword
        $neg0 = "NtOpenSection" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0168 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "DrawTextExW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "FindResourceA" ascii wide fullword
        $pos4 = "FindResourceExW" ascii wide fullword
        $pos5 = "GetFileSize" ascii wide fullword
        $pos6 = "GetFileType" ascii wide fullword
        $pos7 = "GetSystemMetrics" ascii wide fullword
        $pos8 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos9 = "LdrGetDllHandle" ascii wide fullword
        $pos10 = "LoadStringA" ascii wide fullword
        $pos11 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos12 = "NtClose" ascii wide fullword
        $pos13 = "NtCreateFile" ascii wide fullword
        $pos14 = "NtCreateMutant" ascii wide fullword
        $pos15 = "NtDuplicateObject" ascii wide fullword
        $pos16 = "NtFreeVirtualMemory" ascii wide fullword
        $pos17 = "NtMapViewOfSection" ascii wide fullword
        $pos18 = "NtOpenKey" ascii wide fullword
        $pos19 = "NtQueryDirectoryFile" ascii wide fullword
        $pos20 = "NtQueryValueKey" ascii wide fullword
        $pos21 = "NtReadFile" ascii wide fullword
        $pos22 = "NtResumeThread" ascii wide fullword
        $pos23 = "NtTerminateProcess" ascii wide fullword
        $pos24 = "NtWriteFile" ascii wide fullword
        $pos25 = "RegCreateKeyExA" ascii wide fullword
        $pos26 = "RegOpenKeyExA" ascii wide fullword
        $pos27 = "RegQueryValueExA" ascii wide fullword
        $pos28 = "RegSetValueExA" ascii wide fullword
        $pos29 = "SetFilePointer" ascii wide fullword
        $pos30 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0169 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 67
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "DrawTextExW" ascii wide fullword
        $pos2 = "FindResourceA" ascii wide fullword
        $pos3 = "FindResourceExW" ascii wide fullword
        $pos4 = "GetCursorPos" ascii wide fullword
        $pos5 = "GetFileAttributesW" ascii wide fullword
        $pos6 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos7 = "GetFileVersionInfoW" ascii wide fullword
        $pos8 = "GetSystemDirectoryA" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemMetrics" ascii wide fullword
        $pos11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos12 = "LdrGetDllHandle" ascii wide fullword
        $pos13 = "LoadStringA" ascii wide fullword
        $pos14 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos15 = "NtClose" ascii wide fullword
        $pos16 = "NtCreateFile" ascii wide fullword
        $pos17 = "NtCreateMutant" ascii wide fullword
        $pos18 = "NtDelayExecution" ascii wide fullword
        $pos19 = "NtFreeVirtualMemory" ascii wide fullword
        $pos20 = "NtMapViewOfSection" ascii wide fullword
        $pos21 = "NtOpenKey" ascii wide fullword
        $pos22 = "NtQueryValueKey" ascii wide fullword
        $pos23 = "NtReadFile" ascii wide fullword
        $pos24 = "NtWriteFile" ascii wide fullword
        $pos25 = "OleInitialize" ascii wide fullword
        $pos26 = "RegCreateKeyExA" ascii wide fullword
        $pos27 = "RegOpenKeyExA" ascii wide fullword
        $pos28 = "RegQueryValueExA" ascii wide fullword
        $pos29 = "RegSetValueExA" ascii wide fullword
        $pos30 = "SetErrorMode" ascii wide fullword
        $pos31 = "SetFilePointer" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0170 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "FindResourceExW" ascii wide fullword
        $pos2 = "GetAddrInfoW" ascii wide fullword
        $pos3 = "GetFileSize" ascii wide fullword
        $pos4 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos5 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos6 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos7 = "LdrGetDllHandle" ascii wide fullword
        $pos8 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos9 = "NtClose" ascii wide fullword
        $pos10 = "NtCreateFile" ascii wide fullword
        $pos11 = "NtDelayExecution" ascii wide fullword
        $pos12 = "NtDeviceIoControlFile" ascii wide fullword
        $pos13 = "NtDuplicateObject" ascii wide fullword
        $pos14 = "NtFreeVirtualMemory" ascii wide fullword
        $pos15 = "NtMapViewOfSection" ascii wide fullword
        $pos16 = "NtOpenKey" ascii wide fullword
        $pos17 = "NtQuerySystemInformation" ascii wide fullword
        $pos18 = "NtQueryValueKey" ascii wide fullword
        $pos19 = "NtReadFile" ascii wide fullword
        $pos20 = "NtResumeThread" ascii wide fullword
        $pos21 = "NtSetInformationFile" ascii wide fullword
        $pos22 = "RegCreateKeyExW" ascii wide fullword
        $pos23 = "RegEnumValueW" ascii wide fullword
        $pos24 = "RegOpenKeyExA" ascii wide fullword
        $pos25 = "RegOpenKeyExW" ascii wide fullword
        $pos26 = "RegQueryValueExA" ascii wide fullword
        $pos27 = "RegQueryValueExW" ascii wide fullword
        $pos28 = "WSAStartup" ascii wide fullword
        $pos29 = "closesocket" ascii wide fullword
        $pos30 = "getsockname" ascii wide fullword
        $pos31 = "setsockopt" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0171 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "DrawTextExW" ascii wide fullword
        $pos3 = "FindResourceExW" ascii wide fullword
        $pos4 = "GetFileType" ascii wide fullword
        $pos5 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos6 = "GetFileVersionInfoW" ascii wide fullword
        $pos7 = "GetForegroundWindow" ascii wide fullword
        $pos8 = "GetNativeSystemInfo" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemMetrics" ascii wide fullword
        $pos11 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos12 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos13 = "IsDebuggerPresent" ascii wide fullword
        $pos14 = "LdrGetDllHandle" ascii wide fullword
        $pos15 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos16 = "NtClose" ascii wide fullword
        $pos17 = "NtCreateFile" ascii wide fullword
        $pos18 = "NtFreeVirtualMemory" ascii wide fullword
        $pos19 = "NtMapViewOfSection" ascii wide fullword
        $pos20 = "NtOpenKey" ascii wide fullword
        $pos21 = "NtOpenMutant" ascii wide fullword
        $pos22 = "NtOpenSection" ascii wide fullword
        $pos23 = "NtQueryValueKey" ascii wide fullword
        $pos24 = "NtReadFile" ascii wide fullword
        $pos25 = "NtTerminateProcess" ascii wide fullword
        $pos26 = "NtUnmapViewOfSection" ascii wide fullword
        $pos27 = "RegEnumValueW" ascii wide fullword
        $pos28 = "RegOpenKeyExW" ascii wide fullword
        $pos29 = "RegQueryInfoKeyW" ascii wide fullword
        $pos30 = "RegQueryValueExA" ascii wide fullword
        $pos31 = "RegQueryValueExW" ascii wide fullword
        $pos32 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtProtectVirtualMemory" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0172 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CreateDirectoryW" ascii wide fullword
        $pos3 = "CreateProcessInternalW" ascii wide fullword
        $pos4 = "GetFileAttributesW" ascii wide fullword
        $pos5 = "GetFileType" ascii wide fullword
        $pos6 = "GetNativeSystemInfo" ascii wide fullword
        $pos7 = "GetSystemDirectoryW" ascii wide fullword
        $pos8 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos10 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos11 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos12 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos13 = "LdrGetDllHandle" ascii wide fullword
        $pos14 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos15 = "NtClose" ascii wide fullword
        $pos16 = "NtCreateFile" ascii wide fullword
        $pos17 = "NtCreateMutant" ascii wide fullword
        $pos18 = "NtDuplicateObject" ascii wide fullword
        $pos19 = "NtFreeVirtualMemory" ascii wide fullword
        $pos20 = "NtMapViewOfSection" ascii wide fullword
        $pos21 = "NtOpenDirectoryObject" ascii wide fullword
        $pos22 = "NtOpenKey" ascii wide fullword
        $pos23 = "NtOpenKeyEx" ascii wide fullword
        $pos24 = "NtOpenSection" ascii wide fullword
        $pos25 = "NtProtectVirtualMemory" ascii wide fullword
        $pos26 = "NtQueryDirectoryFile" ascii wide fullword
        $pos27 = "NtQueryKey" ascii wide fullword
        $pos28 = "NtQuerySystemInformation" ascii wide fullword
        $pos29 = "NtQueryValueKey" ascii wide fullword
        $pos30 = "NtReadFile" ascii wide fullword
        $pos31 = "NtReadVirtualMemory" ascii wide fullword
        $pos32 = "NtSetValueKey" ascii wide fullword
        $pos33 = "NtUnmapViewOfSection" ascii wide fullword
        $pos34 = "SetErrorMode" ascii wide fullword
        $pos35 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0173 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "FindResourceW" ascii wide fullword
        $pos4 = "GetFileAttributesW" ascii wide fullword
        $pos5 = "GetFileSize" ascii wide fullword
        $pos6 = "GetNativeSystemInfo" ascii wide fullword
        $pos7 = "GetSystemDirectoryW" ascii wide fullword
        $pos8 = "GetSystemMetrics" ascii wide fullword
        $pos9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos10 = "GetTempPathW" ascii wide fullword
        $pos11 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos12 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos13 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos14 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos15 = "NtClose" ascii wide fullword
        $pos16 = "NtCreateFile" ascii wide fullword
        $pos17 = "NtCreateMutant" ascii wide fullword
        $pos18 = "NtDuplicateObject" ascii wide fullword
        $pos19 = "NtFreeVirtualMemory" ascii wide fullword
        $pos20 = "NtMapViewOfSection" ascii wide fullword
        $pos21 = "NtOpenKey" ascii wide fullword
        $pos22 = "NtQueryDirectoryFile" ascii wide fullword
        $pos23 = "NtQuerySystemInformation" ascii wide fullword
        $pos24 = "NtQueryValueKey" ascii wide fullword
        $pos25 = "NtReadFile" ascii wide fullword
        $pos26 = "NtUnmapViewOfSection" ascii wide fullword
        $pos27 = "NtWriteFile" ascii wide fullword
        $pos28 = "RegOpenKeyExA" ascii wide fullword
        $pos29 = "RegOpenKeyExW" ascii wide fullword
        $pos30 = "RegQueryValueExA" ascii wide fullword
        $pos31 = "RegQueryValueExW" ascii wide fullword
        $pos32 = "RegSetValueExA" ascii wide fullword
        $pos33 = "SearchPathW" ascii wide fullword
        $pos34 = "SetFilePointer" ascii wide fullword
        $pos35 = "SetFileTime" ascii wide fullword
        $pos36 = "ShellExecuteExW" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0174 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "FindResourceW" ascii wide fullword
        $pos2 = "GetAdaptersAddresses" ascii wide fullword
        $pos3 = "GetAddrInfoW" ascii wide fullword
        $pos4 = "GetFileType" ascii wide fullword
        $pos5 = "GetNativeSystemInfo" ascii wide fullword
        $pos6 = "GetSystemDirectoryW" ascii wide fullword
        $pos7 = "GetSystemMetrics" ascii wide fullword
        $pos8 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos10 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos11 = "LdrGetDllHandle" ascii wide fullword
        $pos12 = "LookupPrivilegeValueW" ascii wide fullword
        $pos13 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos14 = "NtClose" ascii wide fullword
        $pos15 = "NtCreateFile" ascii wide fullword
        $pos16 = "NtCreateMutant" ascii wide fullword
        $pos17 = "NtDeviceIoControlFile" ascii wide fullword
        $pos18 = "NtDuplicateObject" ascii wide fullword
        $pos19 = "NtFreeVirtualMemory" ascii wide fullword
        $pos20 = "NtMapViewOfSection" ascii wide fullword
        $pos21 = "NtOpenDirectoryObject" ascii wide fullword
        $pos22 = "NtOpenKey" ascii wide fullword
        $pos23 = "NtOpenKeyEx" ascii wide fullword
        $pos24 = "NtProtectVirtualMemory" ascii wide fullword
        $pos25 = "NtQueryKey" ascii wide fullword
        $pos26 = "NtQuerySystemInformation" ascii wide fullword
        $pos27 = "NtQueryValueKey" ascii wide fullword
        $pos28 = "NtResumeThread" ascii wide fullword
        $pos29 = "NtSetInformationFile" ascii wide fullword
        $pos30 = "NtUnmapViewOfSection" ascii wide fullword
        $pos31 = "SetErrorMode" ascii wide fullword
        $pos32 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos33 = "WSAStartup" ascii wide fullword
        $pos34 = "closesocket" ascii wide fullword
        $pos35 = "setsockopt" ascii wide fullword
        $pos36 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0175 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 14
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CreateThread" ascii wide fullword
        $pos3 = "FindResourceExW" ascii wide fullword
        $pos4 = "GetFileAttributesW" ascii wide fullword
        $pos5 = "GetFileSize" ascii wide fullword
        $pos6 = "GetNativeSystemInfo" ascii wide fullword
        $pos7 = "GetSystemDirectoryW" ascii wide fullword
        $pos8 = "GetSystemMetrics" ascii wide fullword
        $pos9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos10 = "GetTempPathW" ascii wide fullword
        $pos11 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos12 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos13 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos14 = "LdrGetDllHandle" ascii wide fullword
        $pos15 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos16 = "NtClose" ascii wide fullword
        $pos17 = "NtCreateFile" ascii wide fullword
        $pos18 = "NtCreateMutant" ascii wide fullword
        $pos19 = "NtDelayExecution" ascii wide fullword
        $pos20 = "NtDuplicateObject" ascii wide fullword
        $pos21 = "NtFreeVirtualMemory" ascii wide fullword
        $pos22 = "NtMapViewOfSection" ascii wide fullword
        $pos23 = "NtOpenKey" ascii wide fullword
        $pos24 = "NtProtectVirtualMemory" ascii wide fullword
        $pos25 = "NtQuerySystemInformation" ascii wide fullword
        $pos26 = "NtQueryValueKey" ascii wide fullword
        $pos27 = "NtReadFile" ascii wide fullword
        $pos28 = "NtSetValueKey" ascii wide fullword
        $pos29 = "NtWriteFile" ascii wide fullword
        $pos30 = "RegEnumValueW" ascii wide fullword
        $pos31 = "RegOpenKeyExA" ascii wide fullword
        $pos32 = "RegOpenKeyExW" ascii wide fullword
        $pos33 = "RegQueryValueExA" ascii wide fullword
        $pos34 = "RegQueryValueExW" ascii wide fullword
        $pos35 = "SetErrorMode" ascii wide fullword
        $pos36 = "SetFileAttributesW" ascii wide fullword
        $pos37 = "ShellExecuteExW" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0176 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 46
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "CreateDirectoryW" ascii wide fullword
        $pos3 = "CryptAcquireContextW" ascii wide fullword
        $pos4 = "FindFirstFileExW" ascii wide fullword
        $pos5 = "FindResourceExW" ascii wide fullword
        $pos6 = "GetFileAttributesW" ascii wide fullword
        $pos7 = "GetFileSize" ascii wide fullword
        $pos8 = "GetFileType" ascii wide fullword
        $pos9 = "GetSystemMetrics" ascii wide fullword
        $pos10 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos11 = "GetTempPathW" ascii wide fullword
        $pos12 = "LdrGetDllHandle" ascii wide fullword
        $pos13 = "LoadStringA" ascii wide fullword
        $pos14 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos15 = "NtClose" ascii wide fullword
        $pos16 = "NtCreateFile" ascii wide fullword
        $pos17 = "NtMapViewOfSection" ascii wide fullword
        $pos18 = "NtOpenKey" ascii wide fullword
        $pos19 = "NtOpenSection" ascii wide fullword
        $pos20 = "NtProtectVirtualMemory" ascii wide fullword
        $pos21 = "NtQueryDirectoryFile" ascii wide fullword
        $pos22 = "NtQueryInformationFile" ascii wide fullword
        $pos23 = "NtQueryKey" ascii wide fullword
        $pos24 = "NtQueryValueKey" ascii wide fullword
        $pos25 = "NtReadFile" ascii wide fullword
        $pos26 = "NtWriteFile" ascii wide fullword
        $pos27 = "OleInitialize" ascii wide fullword
        $pos28 = "RegCreateKeyExA" ascii wide fullword
        $pos29 = "RegOpenKeyExA" ascii wide fullword
        $pos30 = "RegOpenKeyExW" ascii wide fullword
        $pos31 = "RegQueryValueExW" ascii wide fullword
        $pos32 = "RegSetValueExA" ascii wide fullword
        $pos33 = "SearchPathW" ascii wide fullword
        $pos34 = "SetEndOfFile" ascii wide fullword
        $pos35 = "SetErrorMode" ascii wide fullword
        $pos36 = "SetFilePointer" ascii wide fullword
        $pos37 = "SetFileTime" ascii wide fullword
        $pos38 = "SetWindowsHookExA" ascii wide fullword
        $pos39 = "__exception__" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0177 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "CreateDirectoryW" ascii wide fullword
        $pos3 = "CreateProcessInternalW" ascii wide fullword
        $pos4 = "DeleteFileW" ascii wide fullword
        $pos5 = "FindFirstFileExW" ascii wide fullword
        $pos6 = "GetFileAttributesW" ascii wide fullword
        $pos7 = "GetFileType" ascii wide fullword
        $pos8 = "GetNativeSystemInfo" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos12 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos13 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos14 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos15 = "LdrGetDllHandle" ascii wide fullword
        $pos16 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos17 = "NtClose" ascii wide fullword
        $pos18 = "NtCreateFile" ascii wide fullword
        $pos19 = "NtCreateMutant" ascii wide fullword
        $pos20 = "NtDuplicateObject" ascii wide fullword
        $pos21 = "NtMapViewOfSection" ascii wide fullword
        $pos22 = "NtOpenKey" ascii wide fullword
        $pos23 = "NtOpenSection" ascii wide fullword
        $pos24 = "NtQueryDirectoryFile" ascii wide fullword
        $pos25 = "NtQuerySystemInformation" ascii wide fullword
        $pos26 = "NtQueryValueKey" ascii wide fullword
        $pos27 = "NtReadFile" ascii wide fullword
        $pos28 = "NtTerminateProcess" ascii wide fullword
        $pos29 = "NtUnmapViewOfSection" ascii wide fullword
        $pos30 = "NtWriteFile" ascii wide fullword
        $pos31 = "OleInitialize" ascii wide fullword
        $pos32 = "RegOpenKeyExA" ascii wide fullword
        $pos33 = "RegOpenKeyExW" ascii wide fullword
        $pos34 = "RegQueryValueExA" ascii wide fullword
        $pos35 = "RegQueryValueExW" ascii wide fullword
        $pos36 = "RegSetValueExA" ascii wide fullword
        $pos37 = "SetFileAttributesW" ascii wide fullword
        $pos38 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos39 = "ShellExecuteExW" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0178 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "CryptExportKey" ascii wide fullword
        $pos4 = "GetFileAttributesW" ascii wide fullword
        $pos5 = "GetFileSize" ascii wide fullword
        $pos6 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos7 = "GetFileVersionInfoW" ascii wide fullword
        $pos8 = "GetNativeSystemInfo" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos12 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos13 = "IsDebuggerPresent" ascii wide fullword
        $pos14 = "LdrGetDllHandle" ascii wide fullword
        $pos15 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos16 = "NtClose" ascii wide fullword
        $pos17 = "NtCreateFile" ascii wide fullword
        $pos18 = "NtCreateMutant" ascii wide fullword
        $pos19 = "NtDeviceIoControlFile" ascii wide fullword
        $pos20 = "NtDuplicateObject" ascii wide fullword
        $pos21 = "NtEnumerateKey" ascii wide fullword
        $pos22 = "NtFreeVirtualMemory" ascii wide fullword
        $pos23 = "NtMapViewOfSection" ascii wide fullword
        $pos24 = "NtOpenDirectoryObject" ascii wide fullword
        $pos25 = "NtOpenKey" ascii wide fullword
        $pos26 = "NtOpenKeyEx" ascii wide fullword
        $pos27 = "NtProtectVirtualMemory" ascii wide fullword
        $pos28 = "NtQueryDirectoryFile" ascii wide fullword
        $pos29 = "NtQueryKey" ascii wide fullword
        $pos30 = "NtQuerySystemInformation" ascii wide fullword
        $pos31 = "NtQueryValueKey" ascii wide fullword
        $pos32 = "NtReadFile" ascii wide fullword
        $pos33 = "NtResumeThread" ascii wide fullword
        $pos34 = "NtSetValueKey" ascii wide fullword
        $pos35 = "NtUnmapViewOfSection" ascii wide fullword
        $pos36 = "RegEnumValueW" ascii wide fullword
        $pos37 = "RegOpenKeyExW" ascii wide fullword
        $pos38 = "RegQueryInfoKeyW" ascii wide fullword
        $pos39 = "RegQueryValueExW" ascii wide fullword
        $pos40 = "RegSetValueExW" ascii wide fullword
        $pos41 = "RtlAddVectoredExceptionHandler" ascii wide fullword
        $pos42 = "SetErrorMode" ascii wide fullword
        $pos43 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0179 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Delta_d2_0180 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CreateProcessInternalW" ascii wide fullword
        $pos3 = "DeleteFileW" ascii wide fullword
        $pos4 = "GetAdaptersAddresses" ascii wide fullword
        $pos5 = "GetAddrInfoW" ascii wide fullword
        $pos6 = "GetBestInterfaceEx" ascii wide fullword
        $pos7 = "GetFileSize" ascii wide fullword
        $pos8 = "GetNativeSystemInfo" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos11 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos12 = "GetTempPathW" ascii wide fullword
        $pos13 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos14 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos15 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos16 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos17 = "NtClose" ascii wide fullword
        $pos18 = "NtCreateFile" ascii wide fullword
        $pos19 = "NtCreateMutant" ascii wide fullword
        $pos20 = "NtDelayExecution" ascii wide fullword
        $pos21 = "NtDeviceIoControlFile" ascii wide fullword
        $pos22 = "NtDuplicateObject" ascii wide fullword
        $pos23 = "NtFreeVirtualMemory" ascii wide fullword
        $pos24 = "NtMapViewOfSection" ascii wide fullword
        $pos25 = "NtOpenKey" ascii wide fullword
        $pos26 = "NtProtectVirtualMemory" ascii wide fullword
        $pos27 = "NtQueryKey" ascii wide fullword
        $pos28 = "NtQuerySystemInformation" ascii wide fullword
        $pos29 = "NtQueryValueKey" ascii wide fullword
        $pos30 = "NtReadFile" ascii wide fullword
        $pos31 = "NtTerminateProcess" ascii wide fullword
        $pos32 = "NtUnmapViewOfSection" ascii wide fullword
        $pos33 = "NtWriteFile" ascii wide fullword
        $pos34 = "RegCreateKeyExW" ascii wide fullword
        $pos35 = "RegOpenKeyExA" ascii wide fullword
        $pos36 = "RegOpenKeyExW" ascii wide fullword
        $pos37 = "RegQueryValueExA" ascii wide fullword
        $pos38 = "RegQueryValueExW" ascii wide fullword
        $pos39 = "RegSetValueExW" ascii wide fullword
        $pos40 = "ShellExecuteExW" ascii wide fullword
        $pos41 = "WSAStartup" ascii wide fullword
        $pos42 = "closesocket" ascii wide fullword
        $pos43 = "getsockname" ascii wide fullword
        $pos44 = "setsockopt" ascii wide fullword
        $pos45 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0181 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_maniriho_2023_Delta_d2_0182 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CreateActCtxW" ascii wide fullword
        $pos3 = "CreateThread" ascii wide fullword
        $pos4 = "DeleteFileW" ascii wide fullword
        $pos5 = "FindResourceExW" ascii wide fullword
        $pos6 = "FindResourceW" ascii wide fullword
        $pos7 = "GetAdaptersAddresses" ascii wide fullword
        $pos8 = "GetAddrInfoW" ascii wide fullword
        $pos9 = "GetBestInterfaceEx" ascii wide fullword
        $pos10 = "GetFileAttributesW" ascii wide fullword
        $pos11 = "GetFileSize" ascii wide fullword
        $pos12 = "GetNativeSystemInfo" ascii wide fullword
        $pos13 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos14 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos15 = "GetTempPathW" ascii wide fullword
        $pos16 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos17 = "LdrGetDllHandle" ascii wide fullword
        $pos18 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos19 = "NtClose" ascii wide fullword
        $pos20 = "NtCreateFile" ascii wide fullword
        $pos21 = "NtCreateMutant" ascii wide fullword
        $pos22 = "NtDelayExecution" ascii wide fullword
        $pos23 = "NtDeviceIoControlFile" ascii wide fullword
        $pos24 = "NtDuplicateObject" ascii wide fullword
        $pos25 = "NtFreeVirtualMemory" ascii wide fullword
        $pos26 = "NtOpenKey" ascii wide fullword
        $pos27 = "NtProtectVirtualMemory" ascii wide fullword
        $pos28 = "NtQueryInformationFile" ascii wide fullword
        $pos29 = "NtQuerySystemInformation" ascii wide fullword
        $pos30 = "NtQueryValueKey" ascii wide fullword
        $pos31 = "NtReadFile" ascii wide fullword
        $pos32 = "NtResumeThread" ascii wide fullword
        $pos33 = "NtSetInformationFile" ascii wide fullword
        $pos34 = "NtTerminateProcess" ascii wide fullword
        $pos35 = "NtUnmapViewOfSection" ascii wide fullword
        $pos36 = "RegCreateKeyExW" ascii wide fullword
        $pos37 = "RegEnumValueW" ascii wide fullword
        $pos38 = "RegOpenKeyExA" ascii wide fullword
        $pos39 = "RegOpenKeyExW" ascii wide fullword
        $pos40 = "RegQueryValueExA" ascii wide fullword
        $pos41 = "RegQueryValueExW" ascii wide fullword
        $pos42 = "SetErrorMode" ascii wide fullword
        $pos43 = "SetFilePointer" ascii wide fullword
        $pos44 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos45 = "UuidCreate" ascii wide fullword
        $pos46 = "WSAStartup" ascii wide fullword
        $pos47 = "closesocket" ascii wide fullword
        $pos48 = "getsockname" ascii wide fullword
        $pos49 = "setsockopt" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0183 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "DeleteFileW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "FindResourceExW" ascii wide fullword
        $pos5 = "GetAdaptersAddresses" ascii wide fullword
        $pos6 = "GetFileAttributesW" ascii wide fullword
        $pos7 = "GetFileType" ascii wide fullword
        $pos8 = "GetNativeSystemInfo" ascii wide fullword
        $pos9 = "GetSystemDirectoryW" ascii wide fullword
        $pos10 = "GetSystemMetrics" ascii wide fullword
        $pos11 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos12 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos13 = "GetTempPathW" ascii wide fullword
        $pos14 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos15 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos16 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos17 = "LdrGetDllHandle" ascii wide fullword
        $pos18 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos19 = "NtClose" ascii wide fullword
        $pos20 = "NtCreateFile" ascii wide fullword
        $pos21 = "NtCreateMutant" ascii wide fullword
        $pos22 = "NtDelayExecution" ascii wide fullword
        $pos23 = "NtDeviceIoControlFile" ascii wide fullword
        $pos24 = "NtDuplicateObject" ascii wide fullword
        $pos25 = "NtFreeVirtualMemory" ascii wide fullword
        $pos26 = "NtMapViewOfSection" ascii wide fullword
        $pos27 = "NtOpenKey" ascii wide fullword
        $pos28 = "NtQueryDirectoryFile" ascii wide fullword
        $pos29 = "NtQueryInformationFile" ascii wide fullword
        $pos30 = "NtQuerySystemInformation" ascii wide fullword
        $pos31 = "NtQueryValueKey" ascii wide fullword
        $pos32 = "NtReadFile" ascii wide fullword
        $pos33 = "NtTerminateProcess" ascii wide fullword
        $pos34 = "NtUnmapViewOfSection" ascii wide fullword
        $pos35 = "NtWriteFile" ascii wide fullword
        $pos36 = "RegCreateKeyExW" ascii wide fullword
        $pos37 = "RegOpenKeyExA" ascii wide fullword
        $pos38 = "RegOpenKeyExW" ascii wide fullword
        $pos39 = "RegQueryValueExA" ascii wide fullword
        $pos40 = "RegQueryValueExW" ascii wide fullword
        $pos41 = "RegSetValueExW" ascii wide fullword
        $pos42 = "RemoveDirectoryW" ascii wide fullword
        $pos43 = "SetErrorMode" ascii wide fullword
        $pos44 = "SetFilePointer" ascii wide fullword
        $pos45 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos46 = "ShellExecuteExW" ascii wide fullword
        $pos47 = "WSAStartup" ascii wide fullword
        $pos48 = "closesocket" ascii wide fullword
        $pos49 = "socket" ascii wide fullword
        $neg0 = "NtOpenMutant" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0184 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CreateActCtxW" ascii wide fullword
        $pos3 = "CreateDirectoryW" ascii wide fullword
        $pos4 = "CreateProcessInternalW" ascii wide fullword
        $pos5 = "CreateThread" ascii wide fullword
        $pos6 = "DeleteFileW" ascii wide fullword
        $pos7 = "DrawTextExW" ascii wide fullword
        $pos8 = "FindFirstFileExW" ascii wide fullword
        $pos9 = "FindResourceA" ascii wide fullword
        $pos10 = "FindResourceExW" ascii wide fullword
        $pos11 = "GetFileAttributesW" ascii wide fullword
        $pos12 = "GetFileSize" ascii wide fullword
        $pos13 = "GetFileType" ascii wide fullword
        $pos14 = "GetKeyState" ascii wide fullword
        $pos15 = "GetSystemDirectoryW" ascii wide fullword
        $pos16 = "GetSystemMetrics" ascii wide fullword
        $pos17 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos18 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos19 = "GetTempPathW" ascii wide fullword
        $pos20 = "LdrGetDllHandle" ascii wide fullword
        $pos21 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos22 = "NtClose" ascii wide fullword
        $pos23 = "NtCreateFile" ascii wide fullword
        $pos24 = "NtCreateMutant" ascii wide fullword
        $pos25 = "NtDelayExecution" ascii wide fullword
        $pos26 = "NtDuplicateObject" ascii wide fullword
        $pos27 = "NtFreeVirtualMemory" ascii wide fullword
        $pos28 = "NtMapViewOfSection" ascii wide fullword
        $pos29 = "NtOpenKey" ascii wide fullword
        $pos30 = "NtOpenMutant" ascii wide fullword
        $pos31 = "NtOpenSection" ascii wide fullword
        $pos32 = "NtProtectVirtualMemory" ascii wide fullword
        $pos33 = "NtQueryDirectoryFile" ascii wide fullword
        $pos34 = "NtQueryInformationFile" ascii wide fullword
        $pos35 = "NtQueryValueKey" ascii wide fullword
        $pos36 = "NtReadFile" ascii wide fullword
        $pos37 = "NtSetInformationFile" ascii wide fullword
        $pos38 = "NtTerminateProcess" ascii wide fullword
        $pos39 = "NtUnmapViewOfSection" ascii wide fullword
        $pos40 = "NtWriteFile" ascii wide fullword
        $pos41 = "OleInitialize" ascii wide fullword
        $pos42 = "RegCreateKeyExW" ascii wide fullword
        $pos43 = "RegOpenKeyExW" ascii wide fullword
        $pos44 = "RegQueryValueExW" ascii wide fullword
        $pos45 = "RegSetValueExW" ascii wide fullword
        $pos46 = "SetEndOfFile" ascii wide fullword
        $pos47 = "SetErrorMode" ascii wide fullword
        $pos48 = "SetFileAttributesW" ascii wide fullword
        $pos49 = "SetFilePointer" ascii wide fullword
        $pos50 = "SetFilePointerEx" ascii wide fullword
        $pos51 = "SetFileTime" ascii wide fullword
        $pos52 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0185 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "CreateProcessInternalW" ascii wide fullword
        $pos3 = "CryptAcquireContextW" ascii wide fullword
        $pos4 = "DrawTextExW" ascii wide fullword
        $pos5 = "FindFirstFileExW" ascii wide fullword
        $pos6 = "FindResourceA" ascii wide fullword
        $pos7 = "FindResourceExW" ascii wide fullword
        $pos8 = "FindResourceW" ascii wide fullword
        $pos9 = "GetCursorPos" ascii wide fullword
        $pos10 = "GetFileAttributesW" ascii wide fullword
        $pos11 = "GetFileSize" ascii wide fullword
        $pos12 = "GetFileType" ascii wide fullword
        $pos13 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos14 = "GetFileVersionInfoW" ascii wide fullword
        $pos15 = "GetKeyState" ascii wide fullword
        $pos16 = "GetNativeSystemInfo" ascii wide fullword
        $pos17 = "GetSystemDirectoryW" ascii wide fullword
        $pos18 = "GetSystemMetrics" ascii wide fullword
        $pos19 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos20 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos21 = "GetTempPathW" ascii wide fullword
        $pos22 = "GetUserNameA" ascii wide fullword
        $pos23 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos24 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos25 = "IsDebuggerPresent" ascii wide fullword
        $pos26 = "LdrGetDllHandle" ascii wide fullword
        $pos27 = "LoadStringA" ascii wide fullword
        $pos28 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos29 = "NtClose" ascii wide fullword
        $pos30 = "NtCreateFile" ascii wide fullword
        $pos31 = "NtCreateMutant" ascii wide fullword
        $pos32 = "NtDelayExecution" ascii wide fullword
        $pos33 = "NtDuplicateObject" ascii wide fullword
        $pos34 = "NtFreeVirtualMemory" ascii wide fullword
        $pos35 = "NtMapViewOfSection" ascii wide fullword
        $pos36 = "NtOpenKey" ascii wide fullword
        $pos37 = "NtOpenMutant" ascii wide fullword
        $pos38 = "NtOpenSection" ascii wide fullword
        $pos39 = "NtProtectVirtualMemory" ascii wide fullword
        $pos40 = "NtQueryValueKey" ascii wide fullword
        $pos41 = "NtReadFile" ascii wide fullword
        $pos42 = "NtResumeThread" ascii wide fullword
        $pos43 = "NtTerminateProcess" ascii wide fullword
        $pos44 = "NtUnmapViewOfSection" ascii wide fullword
        $pos45 = "NtWriteFile" ascii wide fullword
        $pos46 = "RegOpenKeyExA" ascii wide fullword
        $pos47 = "RegOpenKeyExW" ascii wide fullword
        $pos48 = "RegQueryValueExA" ascii wide fullword
        $pos49 = "RegQueryValueExW" ascii wide fullword
        $pos50 = "SetErrorMode" ascii wide fullword
        $pos51 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos52 = "SetWindowsHookExW" ascii wide fullword
        $pos53 = "ShellExecuteExW" ascii wide fullword
        $pos54 = "__exception__" ascii wide fullword
        $neg0 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0186 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CreateActCtxW" ascii wide fullword
        $pos3 = "CreateDirectoryW" ascii wide fullword
        $pos4 = "CreateProcessInternalW" ascii wide fullword
        $pos5 = "CreateThread" ascii wide fullword
        $pos6 = "DeleteFileW" ascii wide fullword
        $pos7 = "FindFirstFileExW" ascii wide fullword
        $pos8 = "GetFileAttributesW" ascii wide fullword
        $pos9 = "GetFileSize" ascii wide fullword
        $pos10 = "GetFileType" ascii wide fullword
        $pos11 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos12 = "GetFileVersionInfoW" ascii wide fullword
        $pos13 = "GetForegroundWindow" ascii wide fullword
        $pos14 = "GetNativeSystemInfo" ascii wide fullword
        $pos15 = "GetSystemDirectoryW" ascii wide fullword
        $pos16 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos17 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos18 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos19 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos20 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos21 = "IsDebuggerPresent" ascii wide fullword
        $pos22 = "LdrGetDllHandle" ascii wide fullword
        $pos23 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos24 = "NtClose" ascii wide fullword
        $pos25 = "NtCreateFile" ascii wide fullword
        $pos26 = "NtCreateMutant" ascii wide fullword
        $pos27 = "NtDelayExecution" ascii wide fullword
        $pos28 = "NtDuplicateObject" ascii wide fullword
        $pos29 = "NtEnumerateKey" ascii wide fullword
        $pos30 = "NtEnumerateValueKey" ascii wide fullword
        $pos31 = "NtFreeVirtualMemory" ascii wide fullword
        $pos32 = "NtMapViewOfSection" ascii wide fullword
        $pos33 = "NtOpenDirectoryObject" ascii wide fullword
        $pos34 = "NtOpenKey" ascii wide fullword
        $pos35 = "NtOpenKeyEx" ascii wide fullword
        $pos36 = "NtOpenMutant" ascii wide fullword
        $pos37 = "NtOpenSection" ascii wide fullword
        $pos38 = "NtProtectVirtualMemory" ascii wide fullword
        $pos39 = "NtQueryDirectoryFile" ascii wide fullword
        $pos40 = "NtQueryInformationFile" ascii wide fullword
        $pos41 = "NtQueryKey" ascii wide fullword
        $pos42 = "NtQuerySystemInformation" ascii wide fullword
        $pos43 = "NtQueryValueKey" ascii wide fullword
        $pos44 = "NtReadFile" ascii wide fullword
        $pos45 = "NtResumeThread" ascii wide fullword
        $pos46 = "NtSetValueKey" ascii wide fullword
        $pos47 = "NtTerminateProcess" ascii wide fullword
        $pos48 = "NtUnmapViewOfSection" ascii wide fullword
        $pos49 = "NtWriteFile" ascii wide fullword
        $pos50 = "OleInitialize" ascii wide fullword
        $pos51 = "RegCreateKeyExW" ascii wide fullword
        $pos52 = "RegEnumValueW" ascii wide fullword
        $pos53 = "RegOpenKeyExA" ascii wide fullword
        $pos54 = "RegOpenKeyExW" ascii wide fullword
        $pos55 = "RegQueryInfoKeyW" ascii wide fullword
        $pos56 = "RegQueryValueExW" ascii wide fullword
        $pos57 = "RtlAddVectoredContinueHandler" ascii wide fullword
        $pos58 = "SetErrorMode" ascii wide fullword
        $pos59 = "SetFilePointer" ascii wide fullword
        $pos60 = "SetFilePointerEx" ascii wide fullword
        $pos61 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos62 = "ShellExecuteExW" ascii wide fullword
        $neg0 = "DrawTextExW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0187 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CreateActCtxW" ascii wide fullword
        $pos3 = "CreateDirectoryW" ascii wide fullword
        $pos4 = "CreateProcessInternalW" ascii wide fullword
        $pos5 = "DeleteFileW" ascii wide fullword
        $pos6 = "DrawTextExA" ascii wide fullword
        $pos7 = "DrawTextExW" ascii wide fullword
        $pos8 = "EnumWindows" ascii wide fullword
        $pos9 = "FindFirstFileExW" ascii wide fullword
        $pos10 = "FindResourceA" ascii wide fullword
        $pos11 = "FindResourceExW" ascii wide fullword
        $pos12 = "FindResourceW" ascii wide fullword
        $pos13 = "FindWindowW" ascii wide fullword
        $pos14 = "GetCursorPos" ascii wide fullword
        $pos15 = "GetFileAttributesW" ascii wide fullword
        $pos16 = "GetFileSize" ascii wide fullword
        $pos17 = "GetFileVersionInfoSizeW" ascii wide fullword
        $pos18 = "GetFileVersionInfoW" ascii wide fullword
        $pos19 = "GetForegroundWindow" ascii wide fullword
        $pos20 = "GetKeyState" ascii wide fullword
        $pos21 = "GetNativeSystemInfo" ascii wide fullword
        $pos22 = "GetSystemDirectoryA" ascii wide fullword
        $pos23 = "GetSystemDirectoryW" ascii wide fullword
        $pos24 = "GetSystemMetrics" ascii wide fullword
        $pos25 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos26 = "GetSystemWindowsDirectoryA" ascii wide fullword
        $pos27 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos28 = "GetUserNameA" ascii wide fullword
        $pos29 = "IsDebuggerPresent" ascii wide fullword
        $pos30 = "LdrGetDllHandle" ascii wide fullword
        $pos31 = "LoadStringA" ascii wide fullword
        $pos32 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos33 = "NtClose" ascii wide fullword
        $pos34 = "NtCreateFile" ascii wide fullword
        $pos35 = "NtCreateMutant" ascii wide fullword
        $pos36 = "NtDelayExecution" ascii wide fullword
        $pos37 = "NtDeviceIoControlFile" ascii wide fullword
        $pos38 = "NtDuplicateObject" ascii wide fullword
        $pos39 = "NtFreeVirtualMemory" ascii wide fullword
        $pos40 = "NtMapViewOfSection" ascii wide fullword
        $pos41 = "NtOpenKey" ascii wide fullword
        $pos42 = "NtOpenKeyEx" ascii wide fullword
        $pos43 = "NtOpenMutant" ascii wide fullword
        $pos44 = "NtOpenSection" ascii wide fullword
        $pos45 = "NtProtectVirtualMemory" ascii wide fullword
        $pos46 = "NtQueryDirectoryFile" ascii wide fullword
        $pos47 = "NtQueryInformationFile" ascii wide fullword
        $pos48 = "NtQueryKey" ascii wide fullword
        $pos49 = "NtQuerySystemInformation" ascii wide fullword
        $pos50 = "NtQueryValueKey" ascii wide fullword
        $pos51 = "NtReadFile" ascii wide fullword
        $pos52 = "NtResumeThread" ascii wide fullword
        $pos53 = "NtSetInformationFile" ascii wide fullword
        $pos54 = "NtSetValueKey" ascii wide fullword
        $pos55 = "NtTerminateProcess" ascii wide fullword
        $pos56 = "NtUnmapViewOfSection" ascii wide fullword
        $pos57 = "NtWriteFile" ascii wide fullword
        $pos58 = "RegCreateKeyExA" ascii wide fullword
        $pos59 = "RegCreateKeyExW" ascii wide fullword
        $pos60 = "RegDeleteKeyW" ascii wide fullword
        $pos61 = "RegEnumValueW" ascii wide fullword
        $pos62 = "RegOpenKeyExA" ascii wide fullword
        $pos63 = "RegOpenKeyExW" ascii wide fullword
        $pos64 = "RegQueryInfoKeyW" ascii wide fullword
        $pos65 = "RegQueryValueExA" ascii wide fullword
        $pos66 = "RegQueryValueExW" ascii wide fullword
        $pos67 = "RegSetValueExA" ascii wide fullword
        $pos68 = "RegSetValueExW" ascii wide fullword
        $pos69 = "SearchPathW" ascii wide fullword
        $pos70 = "SendNotifyMessageA" ascii wide fullword
        $pos71 = "SendNotifyMessageW" ascii wide fullword
        $pos72 = "SetEndOfFile" ascii wide fullword
        $pos73 = "SetErrorMode" ascii wide fullword
        $pos74 = "SetFilePointer" ascii wide fullword
        $pos75 = "SetFileTime" ascii wide fullword
        $pos76 = "UuidCreate" ascii wide fullword
        $neg0 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0188 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CoInitializeSecurity" ascii wide fullword
        $pos3 = "CopyFileA" ascii wide fullword
        $pos4 = "CreateActCtxW" ascii wide fullword
        $pos5 = "CreateDirectoryW" ascii wide fullword
        $pos6 = "CreateProcessInternalW" ascii wide fullword
        $pos7 = "CreateThread" ascii wide fullword
        $pos8 = "CryptAcquireContextW" ascii wide fullword
        $pos9 = "DeleteFileW" ascii wide fullword
        $pos10 = "DrawTextExW" ascii wide fullword
        $pos11 = "FindFirstFileExW" ascii wide fullword
        $pos12 = "FindResourceExW" ascii wide fullword
        $pos13 = "FindResourceW" ascii wide fullword
        $pos14 = "GetAdaptersAddresses" ascii wide fullword
        $pos15 = "GetAddrInfoW" ascii wide fullword
        $pos16 = "GetBestInterfaceEx" ascii wide fullword
        $pos17 = "GetFileAttributesW" ascii wide fullword
        $pos18 = "GetFileSize" ascii wide fullword
        $pos19 = "GetFileType" ascii wide fullword
        $pos20 = "GetForegroundWindow" ascii wide fullword
        $pos21 = "GetKeyState" ascii wide fullword
        $pos22 = "GetNativeSystemInfo" ascii wide fullword
        $pos23 = "GetSystemDirectoryA" ascii wide fullword
        $pos24 = "GetSystemDirectoryW" ascii wide fullword
        $pos25 = "GetSystemMetrics" ascii wide fullword
        $pos26 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos27 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos28 = "GetTempPathW" ascii wide fullword
        $pos29 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos30 = "IsDebuggerPresent" ascii wide fullword
        $pos31 = "LdrGetDllHandle" ascii wide fullword
        $pos32 = "LookupPrivilegeValueW" ascii wide fullword
        $pos33 = "NetGetJoinInformation" ascii wide fullword
        $pos34 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos35 = "NtClose" ascii wide fullword
        $pos36 = "NtCreateFile" ascii wide fullword
        $pos37 = "NtCreateMutant" ascii wide fullword
        $pos38 = "NtDelayExecution" ascii wide fullword
        $pos39 = "NtDeviceIoControlFile" ascii wide fullword
        $pos40 = "NtDuplicateObject" ascii wide fullword
        $pos41 = "NtEnumerateKey" ascii wide fullword
        $pos42 = "NtEnumerateValueKey" ascii wide fullword
        $pos43 = "NtFreeVirtualMemory" ascii wide fullword
        $pos44 = "NtMapViewOfSection" ascii wide fullword
        $pos45 = "NtOpenDirectoryObject" ascii wide fullword
        $pos46 = "NtOpenKey" ascii wide fullword
        $pos47 = "NtOpenKeyEx" ascii wide fullword
        $pos48 = "NtOpenMutant" ascii wide fullword
        $pos49 = "NtOpenSection" ascii wide fullword
        $pos50 = "NtProtectVirtualMemory" ascii wide fullword
        $pos51 = "NtQueryInformationFile" ascii wide fullword
        $pos52 = "NtQueryKey" ascii wide fullword
        $pos53 = "NtQuerySystemInformation" ascii wide fullword
        $pos54 = "NtQueryValueKey" ascii wide fullword
        $pos55 = "NtReadFile" ascii wide fullword
        $pos56 = "NtResumeThread" ascii wide fullword
        $pos57 = "NtSetValueKey" ascii wide fullword
        $pos58 = "NtUnmapViewOfSection" ascii wide fullword
        $pos59 = "NtWriteFile" ascii wide fullword
        $pos60 = "OleInitialize" ascii wide fullword
        $pos61 = "RegCreateKeyExA" ascii wide fullword
        $pos62 = "RegCreateKeyExW" ascii wide fullword
        $pos63 = "RegEnumValueW" ascii wide fullword
        $pos64 = "RegOpenKeyExA" ascii wide fullword
        $pos65 = "RegOpenKeyExW" ascii wide fullword
        $pos66 = "RegQueryInfoKeyW" ascii wide fullword
        $pos67 = "RegQueryValueExA" ascii wide fullword
        $pos68 = "RegQueryValueExW" ascii wide fullword
        $pos69 = "RegSetValueExW" ascii wide fullword
        $pos70 = "SearchPathW" ascii wide fullword
        $pos71 = "SetErrorMode" ascii wide fullword
        $pos72 = "SetFileAttributesW" ascii wide fullword
        $pos73 = "SetFilePointer" ascii wide fullword
        $pos74 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos75 = "SetWindowsHookExW" ascii wide fullword
        $pos76 = "UuidCreate" ascii wide fullword
        $pos77 = "WSAStartup" ascii wide fullword
        $pos78 = "__exception__" ascii wide fullword
        $pos79 = "closesocket" ascii wide fullword
        $pos80 = "setsockopt" ascii wide fullword
        $pos81 = "socket" ascii wide fullword
        $neg0 = "LookupAccountSidW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Delta_d2_0189 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CoInitializeSecurity" ascii wide fullword
        $pos3 = "CreateActCtxW" ascii wide fullword
        $pos4 = "CreateDirectoryW" ascii wide fullword
        $pos5 = "CreateProcessInternalW" ascii wide fullword
        $pos6 = "CreateThread" ascii wide fullword
        $pos7 = "CryptAcquireContextW" ascii wide fullword
        $pos8 = "DeleteFileW" ascii wide fullword
        $pos9 = "DrawTextExW" ascii wide fullword
        $pos10 = "FindFirstFileExW" ascii wide fullword
        $pos11 = "FindResourceExW" ascii wide fullword
        $pos12 = "FindResourceW" ascii wide fullword
        $pos13 = "GetAdaptersAddresses" ascii wide fullword
        $pos14 = "GetAddrInfoW" ascii wide fullword
        $pos15 = "GetBestInterfaceEx" ascii wide fullword
        $pos16 = "GetFileAttributesW" ascii wide fullword
        $pos17 = "GetFileSize" ascii wide fullword
        $pos18 = "GetFileType" ascii wide fullword
        $pos19 = "GetForegroundWindow" ascii wide fullword
        $pos20 = "GetKeyState" ascii wide fullword
        $pos21 = "GetNativeSystemInfo" ascii wide fullword
        $pos22 = "GetSystemDirectoryW" ascii wide fullword
        $pos23 = "GetSystemMetrics" ascii wide fullword
        $pos24 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos25 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos26 = "GetTempPathW" ascii wide fullword
        $pos27 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos28 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos29 = "GlobalMemoryStatusEx" ascii wide fullword
        $pos30 = "IsDebuggerPresent" ascii wide fullword
        $pos31 = "LdrGetDllHandle" ascii wide fullword
        $pos32 = "NetGetJoinInformation" ascii wide fullword
        $pos33 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos34 = "NtClose" ascii wide fullword
        $pos35 = "NtCreateFile" ascii wide fullword
        $pos36 = "NtCreateMutant" ascii wide fullword
        $pos37 = "NtDelayExecution" ascii wide fullword
        $pos38 = "NtDeviceIoControlFile" ascii wide fullword
        $pos39 = "NtDuplicateObject" ascii wide fullword
        $pos40 = "NtEnumerateKey" ascii wide fullword
        $pos41 = "NtEnumerateValueKey" ascii wide fullword
        $pos42 = "NtFreeVirtualMemory" ascii wide fullword
        $pos43 = "NtMapViewOfSection" ascii wide fullword
        $pos44 = "NtOpenDirectoryObject" ascii wide fullword
        $pos45 = "NtOpenKey" ascii wide fullword
        $pos46 = "NtOpenKeyEx" ascii wide fullword
        $pos47 = "NtOpenMutant" ascii wide fullword
        $pos48 = "NtOpenSection" ascii wide fullword
        $pos49 = "NtProtectVirtualMemory" ascii wide fullword
        $pos50 = "NtQueryInformationFile" ascii wide fullword
        $pos51 = "NtQueryKey" ascii wide fullword
        $pos52 = "NtQuerySystemInformation" ascii wide fullword
        $pos53 = "NtQueryValueKey" ascii wide fullword
        $pos54 = "NtReadFile" ascii wide fullword
        $pos55 = "NtResumeThread" ascii wide fullword
        $pos56 = "NtSetValueKey" ascii wide fullword
        $pos57 = "NtTerminateProcess" ascii wide fullword
        $pos58 = "NtUnmapViewOfSection" ascii wide fullword
        $pos59 = "NtWriteFile" ascii wide fullword
        $pos60 = "OleInitialize" ascii wide fullword
        $pos61 = "RegCreateKeyExA" ascii wide fullword
        $pos62 = "RegCreateKeyExW" ascii wide fullword
        $pos63 = "RegEnumValueW" ascii wide fullword
        $pos64 = "RegOpenKeyExA" ascii wide fullword
        $pos65 = "RegOpenKeyExW" ascii wide fullword
        $pos66 = "RegQueryInfoKeyW" ascii wide fullword
        $pos67 = "RegQueryValueExA" ascii wide fullword
        $pos68 = "RegQueryValueExW" ascii wide fullword
        $pos69 = "RegSetValueExW" ascii wide fullword
        $pos70 = "SetErrorMode" ascii wide fullword
        $pos71 = "SetFileAttributesW" ascii wide fullword
        $pos72 = "SetFilePointer" ascii wide fullword
        $pos73 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos74 = "SetWindowsHookExW" ascii wide fullword
        $pos75 = "ShellExecuteExW" ascii wide fullword
        $pos76 = "UuidCreate" ascii wide fullword
        $pos77 = "WSAStartup" ascii wide fullword
        $pos78 = "__exception__" ascii wide fullword
        $pos79 = "closesocket" ascii wide fullword
        $pos80 = "setsockopt" ascii wide fullword
        $pos81 = "socket" ascii wide fullword
        $neg0 = "SetFilePointerEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_maniriho_2023_Gamma_d2_0190 {
    meta:
        source = "maniriho_2023"
        generated_utc = "2026-11-29T12:23:35Z"
        model_version = "APIARY-Baseline"
        category = "Gamma"
        train_support = 10
        val_precision = "0.6667"
        val_fp = 5
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindResourceA" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetSystemDirectoryA" ascii wide fullword
        $pos4 = "GetSystemDirectoryW" ascii wide fullword
        $pos5 = "GetSystemTimeAsFileTime" ascii wide fullword
        $pos6 = "MessageBoxTimeoutW" ascii wide fullword
        $pos7 = "NtAllocateVirtualMemory" ascii wide fullword
        $pos8 = "NtClose" ascii wide fullword
        $pos9 = "NtCreateFile" ascii wide fullword
        $pos10 = "NtCreateMutant" ascii wide fullword
        $pos11 = "NtFreeVirtualMemory" ascii wide fullword
        $pos12 = "NtMapViewOfSection" ascii wide fullword
        $pos13 = "NtOpenKey" ascii wide fullword
        $pos14 = "NtOpenKeyEx" ascii wide fullword
        $pos15 = "NtQueryDirectoryFile" ascii wide fullword
        $pos16 = "NtQueryInformationFile" ascii wide fullword
        $pos17 = "NtQueryKey" ascii wide fullword
        $pos18 = "NtQueryValueKey" ascii wide fullword
        $pos19 = "NtReadFile" ascii wide fullword
        $pos20 = "NtTerminateProcess" ascii wide fullword
        $pos21 = "NtUnmapViewOfSection" ascii wide fullword
        $pos22 = "SetErrorMode" ascii wide fullword
        $pos23 = "SetFilePointer" ascii wide fullword
    condition:
        all of ($pos*)
}
