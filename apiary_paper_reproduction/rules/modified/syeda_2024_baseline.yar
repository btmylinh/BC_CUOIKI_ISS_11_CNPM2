/*
 * APIARY-Baseline Automatic YARA Rule Set (DT135)
 * Source Dataset: syeda_2024 | Generated UTC: 2026-11-29T12:21:55Z
 * Config Hash: c9cd72b4f2d7 | d_MIN = 2 | k_ratio = 0.85
 * Rules: Raw=203 -> Final=144 (-29.06%)
 * M2 Softened=0, DeltaPruned=0 | M3 ValPruned=0, SetCoverDropped=0
 */


rule APIARYM_syeda_2024_Lambda_d2_0001 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 55
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0002 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "ShellExecuteExW" ascii wide fullword
        $pos2 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0003 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0004 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 66
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrLoadDll" ascii wide fullword
        $pos1 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos2 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0005 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "ShellExecuteExW" ascii wide fullword
        $pos3 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0006 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 48
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos1 = "WSAStartup" ascii wide fullword
        $pos2 = "__exception__" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0007 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 40
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "NtResumeThread" ascii wide fullword
        $pos3 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0008 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 66
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "WSAStartup" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0009 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetNativeSystemInfo" ascii wide fullword
        $pos1 = "NtDeviceIoControlFile" ascii wide fullword
        $pos2 = "RegQueryValueExA" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0010 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "OutputDebugStringA" ascii wide fullword
        $pos2 = "WSAStartup" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0011 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 48
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindResourceExW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0012 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 53
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0013 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 41
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0014 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetUserNameW" ascii wide fullword
        $pos1 = "NtResumeThread" ascii wide fullword
        $pos2 = "__exception__" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0015 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 35
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetTimeZoneInformation" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "closesocket" ascii wide fullword
        $pos3 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0016 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 47
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0017 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 43
        val_precision = "0.9773"
        val_fp = 1
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindResourceExW" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "WSAStartup" ascii wide fullword
        $pos3 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0018 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 33
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtProtectVirtualMemory" ascii wide fullword
        $pos1 = "SHGetFolderPathW" ascii wide fullword
        $pos2 = "ShellExecuteExW" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0019 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 33
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtProtectVirtualMemory" ascii wide fullword
        $pos1 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos2 = "closesocket" ascii wide fullword
        $pos3 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0020 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CertControlStore" ascii wide fullword
        $pos1 = "GetUserNameExW" ascii wide fullword
        $pos2 = "closesocket" ascii wide fullword
        $pos3 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0021 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
        $pos3 = "NtGetContextThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0022 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtQueryKey" ascii wide fullword
        $pos1 = "OutputDebugStringA" ascii wide fullword
        $pos2 = "ShellExecuteExW" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0023 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetComputerNameA" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0024 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 23
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "NtQueryKey" ascii wide fullword
        $pos3 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0025 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtSetInformationFile" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0026 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "closesocket" ascii wide fullword
        $pos3 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0027 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "NtQueryKey" ascii wide fullword
        $pos3 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0028 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetUserNameExW" ascii wide fullword
        $pos2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos3 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0029 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos2 = "__exception__" ascii wide fullword
        $pos3 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0031 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 19
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "NtOpenThread" ascii wide fullword
        $pos2 = "ShellExecuteExW" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0032 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "RegDeleteKeyA" ascii wide fullword
        $pos4 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0033 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 35
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos2 = "WSAStartup" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
        $pos4 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0034 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtGetContextThread" ascii wide fullword
        $pos3 = "__exception__" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0035 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 48
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "SHGetFolderPathW" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0036 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 53
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "NtResumeThread" ascii wide fullword
        $pos3 = "SHGetFolderPathW" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0037 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 35
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "GetTimeZoneInformation" ascii wide fullword
        $pos4 = "NtQueryInformationFile" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0038 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 63
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "NtTerminateProcess" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0039 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 33
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "GetUserNameW" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0040 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "RegSetValueExW" ascii wide fullword
        $pos4 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0041 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 54
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos4 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0042 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 54
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "WSAStartup" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0043 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "SHGetFolderPathW" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0044 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "SetErrorMode" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos4 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0045 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetTimeZoneInformation" ascii wide fullword
        $pos3 = "GetUserNameW" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0046 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetUserNameExW" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "NtResumeThread" ascii wide fullword
        $pos3 = "SHGetFolderPathW" ascii wide fullword
        $pos4 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0047 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 65
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "WSAStartup" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0048 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "GetComputerNameA" ascii wide fullword
        $pos2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos3 = "WSAStartup" ascii wide fullword
        $pos4 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0049 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LookupPrivilegeValueW" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "RegSetValueExW" ascii wide fullword
        $pos3 = "closesocket" ascii wide fullword
        $pos4 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0050 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 27
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetUserNameExW" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "ShellExecuteExW" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0051 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "NtOpenThread" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos4 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0052 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 30
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "NtWriteFile" ascii wide fullword
        $pos3 = "RegSetValueExW" ascii wide fullword
        $pos4 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0053 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 44
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetUserNameExW" ascii wide fullword
        $pos2 = "GetUserNameW" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0054 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 27
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetFileInformationByHandleEx" ascii wide fullword
        $pos3 = "GetTimeZoneInformation" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0055 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 47
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LookupPrivilegeValueW" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "RegQueryValueExA" ascii wide fullword
        $pos3 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos4 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0056 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeSecurity" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "RegQueryValueExA" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0057 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "CreateProcessInternalW" ascii wide fullword
        $pos3 = "GetTimeZoneInformation" ascii wide fullword
        $pos4 = "NtQueryKey" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0058 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 61
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "CreateProcessInternalW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "NtGetContextThread" ascii wide fullword
        $pos5 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0059 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 47
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "GetUserNameW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtResumeThread" ascii wide fullword
        $pos5 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0060 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 63
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "GetFileInformationByHandle" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0061 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtOpenThread" ascii wide fullword
        $pos3 = "NtQueryKey" ascii wide fullword
        $pos4 = "ShellExecuteExW" ascii wide fullword
        $pos5 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0062 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 53
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "NtCreateMutant" ascii wide fullword
        $pos4 = "NtDeviceIoControlFile" ascii wide fullword
        $pos5 = "NtOpenFile" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0063 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 43
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "NtDeviceIoControlFile" ascii wide fullword
        $pos3 = "NtOpenFile" ascii wide fullword
        $pos4 = "NtQueryInformationFile" ascii wide fullword
        $pos5 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0064 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "LookupPrivilegeValueW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtDeviceIoControlFile" ascii wide fullword
        $pos4 = "NtResumeThread" ascii wide fullword
        $pos5 = "RegSetValueExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0065 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 37
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileInformationByHandle" ascii wide fullword
        $pos4 = "GetTimeZoneInformation" ascii wide fullword
        $pos5 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0066 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 51
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetSystemDirectoryW" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "RegCloseKey" ascii wide fullword
        $pos3 = "RegOpenKeyExA" ascii wide fullword
        $pos4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos5 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0067 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 80
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_syeda_2024_Lambda_d2_0068 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "GetTimeZoneInformation" ascii wide fullword
        $pos4 = "LookupPrivilegeValueW" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0069 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 60
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "NtGetContextThread" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0070 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 51
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0071 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 35
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "RegSetValueExW" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0072 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 61
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileInformationByHandle" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "SHGetFolderPathW" ascii wide fullword
        $pos5 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0073 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "RegQueryValueExA" ascii wide fullword
        $pos5 = "socket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0074 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 35
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "GetUserNameW" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0075 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 58
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "LookupPrivilegeValueW" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SHGetFolderPathW" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0076 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 27
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetUserNameExW" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "NtResumeThread" ascii wide fullword
        $pos5 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0077 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "GetUserNameExW" ascii wide fullword
        $pos3 = "NtGetContextThread" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0078 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 51
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoUninitialize" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "GetNativeSystemInfo" ascii wide fullword
        $pos5 = "UuidCreate" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0079 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 33
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "FindResourceExW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtQueryKey" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0080 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileInformationByHandle" ascii wide fullword
        $pos4 = "GetUserNameW" ascii wide fullword
        $pos5 = "OleInitialize" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0081 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtQueryInformationFile" ascii wide fullword
        $pos6 = "NtQueryKey" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0082 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 29
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "GetUserNameExW" ascii wide fullword
        $pos3 = "GetUserNameW" ascii wide fullword
        $pos4 = "LookupPrivilegeValueW" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0083 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 46
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "GetUserNameExW" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0084 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetUserNameW" ascii wide fullword
        $pos3 = "NtGetContextThread" ascii wide fullword
        $pos4 = "NtQueryKey" ascii wide fullword
        $pos5 = "NtSuspendThread" ascii wide fullword
        $pos6 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0085 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "GetTimeZoneInformation" ascii wide fullword
        $pos2 = "GetUserNameW" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0086 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 79
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_syeda_2024_Lambda_d2_0087 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 68
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoUninitialize" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "LoadStringW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "SHGetFolderPathW" ascii wide fullword
        $pos6 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0088 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 59
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetTempPathW" ascii wide fullword
        $pos4 = "LoadStringW" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0089 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 53
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0090 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 75
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtResumeThread" ascii wide fullword
        $pos5 = "WSAStartup" ascii wide fullword
        $pos6 = "closesocket" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0091 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos4 = "NtDeviceIoControlFile" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0092 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 41
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos6 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0093 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 26
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetTimeZoneInformation" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "NtGetContextThread" ascii wide fullword
        $pos5 = "UuidCreate" ascii wide fullword
        $pos6 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0094 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 52
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtQueryKey" ascii wide fullword
        $pos4 = "NtQuerySystemInformation" ascii wide fullword
        $pos5 = "OleInitialize" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0095 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "NtProtectVirtualMemory" ascii wide fullword
        $pos2 = "NtQueryKey" ascii wide fullword
        $pos3 = "NtQuerySystemInformation" ascii wide fullword
        $pos4 = "RegCloseKey" ascii wide fullword
        $pos5 = "SHGetFolderPathW" ascii wide fullword
        $pos6 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0096 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 122
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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

rule APIARYM_syeda_2024_Lambda_d2_0097 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 51
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "GetTimeZoneInformation" ascii wide fullword
        $pos3 = "NtCreateMutant" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "NtWriteFile" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0098 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 59
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindResourceExW" ascii wide fullword
        $pos1 = "GetFileSize" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "RegQueryValueExA" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0099 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetTimeZoneInformation" ascii wide fullword
        $pos3 = "NtGetContextThread" ascii wide fullword
        $pos4 = "NtOpenThread" ascii wide fullword
        $pos5 = "NtQueryKey" ascii wide fullword
        $pos6 = "NtSuspendThread" ascii wide fullword
        $pos7 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0100 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 49
        val_precision = "0.9800"
        val_fp = 1
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "NtDuplicateObject" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtQueryKey" ascii wide fullword
        $pos5 = "NtQuerySystemInformation" ascii wide fullword
        $pos6 = "NtResumeThread" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0101 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtOpenThread" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0102 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "GetUserNameExW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "SHGetFolderPathW" ascii wide fullword
        $pos7 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0103 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 75
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "NtCreateMutant" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtQuerySystemInformation" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0104 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetTimeZoneInformation" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "SHGetFolderPathW" ascii wide fullword
        $pos7 = "__exception__" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0105 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0106 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0107 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 37
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "NtOpenThread" ascii wide fullword
        $pos3 = "NtResumeThread" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "RegEnumKeyW" ascii wide fullword
        $pos6 = "RegQueryValueExA" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0108 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 64
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtResumeThread" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos7 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0109 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 27
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "GetUserNameExW" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtResumeThread" ascii wide fullword
        $pos5 = "SHGetFolderPathW" ascii wide fullword
        $pos6 = "ShellExecuteExW" ascii wide fullword
        $pos7 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0110 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateDirectoryW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtOpenThread" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0111 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "GetTimeZoneInformation" ascii wide fullword
        $pos4 = "LookupPrivilegeValueW" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtResumeThread" ascii wide fullword
        $pos7 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0112 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 46
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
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
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0113 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "GetFileInformationByHandle" ascii wide fullword
        $pos2 = "GetUserNameExW" ascii wide fullword
        $pos3 = "NtGetContextThread" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "NtResumeThread" ascii wide fullword
        $pos6 = "NtSuspendThread" ascii wide fullword
        $pos7 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0114 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 58
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "LookupPrivilegeValueW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtResumeThread" ascii wide fullword
        $pos7 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0115 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 61
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeSecurity" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "LoadStringW" ascii wide fullword
        $pos4 = "LookupPrivilegeValueW" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtTerminateProcess" ascii wide fullword
        $pos7 = "SHGetFolderPathW" ascii wide fullword
        $pos8 = "UuidCreate" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0116 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetComputerNameA" ascii wide fullword
        $pos3 = "GetFileInformationByHandle" ascii wide fullword
        $pos4 = "GetNativeSystemInfo" ascii wide fullword
        $pos5 = "GetSystemMetrics" ascii wide fullword
        $pos6 = "LoadStringW" ascii wide fullword
        $pos7 = "NtCreateMutant" ascii wide fullword
        $pos8 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0117 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 26
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateProcessInternalW" ascii wide fullword
        $pos1 = "CryptAcquireContextW" ascii wide fullword
        $pos2 = "GetTimeZoneInformation" ascii wide fullword
        $pos3 = "GetUserNameExW" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtProtectVirtualMemory" ascii wide fullword
        $pos6 = "NtResumeThread" ascii wide fullword
        $pos7 = "SHGetFolderPathW" ascii wide fullword
        $pos8 = "WSAStartup" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0118 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 44
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CreateDirectoryW" ascii wide fullword
        $pos2 = "CreateProcessInternalW" ascii wide fullword
        $pos3 = "FindFirstFileExW" ascii wide fullword
        $pos4 = "GetNativeSystemInfo" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtQueryKey" ascii wide fullword
        $pos8 = "OleInitialize" ascii wide fullword
        $pos9 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Lambda_d2_0119 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 27
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CryptAcquireContextW" ascii wide fullword
        $pos1 = "FindResourceExW" ascii wide fullword
        $pos2 = "GetFileInformationByHandle" ascii wide fullword
        $pos3 = "LoadResource" ascii wide fullword
        $pos4 = "NtCreateMutant" ascii wide fullword
        $pos5 = "NtOpenFile" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtQueryKey" ascii wide fullword
        $pos8 = "NtQuerySystemInformation" ascii wide fullword
        $pos9 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_syeda_2024_Delta_d2_0120 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "__exception__" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0121 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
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
        $pos1 = "__exception__" ascii wide fullword
        $neg0 = "LdrLoadDll" ascii wide fullword
        $neg1 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0122 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtCreateMutant" ascii wide fullword
        $pos1 = "NtDuplicateObject" ascii wide fullword
        $pos2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0123 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrLoadDll" ascii wide fullword
        $pos1 = "NtTerminateProcess" ascii wide fullword
        $pos2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
        $neg1 = "MessageBoxTimeoutA" ascii wide fullword
        $neg2 = "WriteConsoleA" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0124 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetSystemInfo" ascii wide fullword
        $pos1 = "LdrGetDllHandle" ascii wide fullword
        $pos2 = "NtDeviceIoControlFile" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "LdrLoadDll" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0125 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 107
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "LdrLoadDll" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "GetSystemDirectoryW" ascii wide fullword
        $neg1 = "RegCloseKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0126 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 106
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "LdrLoadDll" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SetErrorMode" ascii wide fullword
        $pos5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "GetSystemDirectoryW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0127 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "GetFileSize" ascii wide fullword
        $pos1 = "LdrGetDllHandle" ascii wide fullword
        $pos2 = "LdrLoadDll" ascii wide fullword
        $pos3 = "NtReadFile" ascii wide fullword
        $pos4 = "RegQueryValueExW" ascii wide fullword
        $pos5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "GetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0128 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindResourceExW" ascii wide fullword
        $pos1 = "LdrGetDllHandle" ascii wide fullword
        $pos2 = "LdrLoadDll" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtTerminateProcess" ascii wide fullword
        $pos5 = "SetErrorMode" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "RegCloseKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0129 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "LdrLoadDll" ascii wide fullword
        $pos2 = "NtOpenProcess" ascii wide fullword
        $pos3 = "NtProtectVirtualMemory" ascii wide fullword
        $pos4 = "NtQuerySystemInformation" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "GetFileAttributesW" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0130 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 79
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "LdrGetDllHandle" ascii wide fullword
        $pos1 = "LdrLoadDll" ascii wide fullword
        $pos2 = "NtProtectVirtualMemory" ascii wide fullword
        $pos3 = "NtTerminateProcess" ascii wide fullword
        $pos4 = "SetErrorMode" ascii wide fullword
        $pos5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $pos6 = "WSAStartup" ascii wide fullword
        $neg0 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0131 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 41
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateThread" ascii wide fullword
        $pos1 = "GetSystemInfo" ascii wide fullword
        $pos2 = "LdrGetDllHandle" ascii wide fullword
        $pos3 = "LdrLoadDll" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtTerminateProcess" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtQueryKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0132 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "LdrLoadDll" ascii wide fullword
        $pos3 = "LoadStringW" ascii wide fullword
        $pos4 = "NtProtectVirtualMemory" ascii wide fullword
        $pos5 = "SetErrorMode" ascii wide fullword
        $pos6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0133 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetSystemInfo" ascii wide fullword
        $pos3 = "LdrGetDllHandle" ascii wide fullword
        $pos4 = "LdrLoadDll" ascii wide fullword
        $pos5 = "LoadStringW" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "SetErrorMode" ascii wide fullword
        $pos8 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "CoInitializeEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0134 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindResourceExW" ascii wide fullword
        $pos1 = "GetSystemMetrics" ascii wide fullword
        $pos2 = "GetTempPathW" ascii wide fullword
        $pos3 = "LdrGetDllHandle" ascii wide fullword
        $pos4 = "LdrLoadDll" ascii wide fullword
        $pos5 = "LoadResource" ascii wide fullword
        $pos6 = "NtDelayExecution" ascii wide fullword
        $pos7 = "NtQueryAttributesFile" ascii wide fullword
        $pos8 = "RegOpenKeyExA" ascii wide fullword
        $neg0 = "RegCloseKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0135 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 76
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "CreateProcessInternalW" ascii wide fullword
        $pos2 = "GetFileAttributesW" ascii wide fullword
        $pos3 = "GetSystemInfo" ascii wide fullword
        $pos4 = "LdrLoadDll" ascii wide fullword
        $pos5 = "LoadStringW" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtReadFile" ascii wide fullword
        $pos8 = "SetErrorMode" ascii wide fullword
        $pos9 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0136 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "FindFirstFileExW" ascii wide fullword
        $pos1 = "GetSystemDirectoryW" ascii wide fullword
        $pos2 = "GetSystemInfo" ascii wide fullword
        $pos3 = "LdrGetDllHandle" ascii wide fullword
        $pos4 = "LdrLoadDll" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtProtectVirtualMemory" ascii wide fullword
        $pos7 = "NtQuerySystemInformation" ascii wide fullword
        $pos8 = "NtTerminateProcess" ascii wide fullword
        $pos9 = "SHGetFolderPathW" ascii wide fullword
        $neg0 = "RegCloseKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0137 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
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
        $pos1 = "GetFileAttributesW" ascii wide fullword
        $pos2 = "GetFileSize" ascii wide fullword
        $pos3 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos4 = "GetTempPathW" ascii wide fullword
        $pos5 = "LdrLoadDll" ascii wide fullword
        $pos6 = "LoadResource" ascii wide fullword
        $pos7 = "NtOpenFile" ascii wide fullword
        $pos8 = "NtQueryDirectoryFile" ascii wide fullword
        $pos9 = "NtQueryInformationFile" ascii wide fullword
        $pos10 = "NtReadFile" ascii wide fullword
        $pos11 = "NtSetInformationFile" ascii wide fullword
        $pos12 = "NtWriteFile" ascii wide fullword
        $pos13 = "RegCloseKey" ascii wide fullword
        $pos14 = "SetErrorMode" ascii wide fullword
        $neg0 = "LdrGetDllHandle" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0138 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CreateActCtxW" ascii wide fullword
        $pos1 = "FindFirstFileExW" ascii wide fullword
        $pos2 = "GetNativeSystemInfo" ascii wide fullword
        $pos3 = "GetSystemDirectoryW" ascii wide fullword
        $pos4 = "GetSystemInfo" ascii wide fullword
        $pos5 = "LdrGetDllHandle" ascii wide fullword
        $pos6 = "LdrLoadDll" ascii wide fullword
        $pos7 = "LoadStringW" ascii wide fullword
        $pos8 = "NtDeviceIoControlFile" ascii wide fullword
        $pos9 = "NtOpenFile" ascii wide fullword
        $pos10 = "NtProtectVirtualMemory" ascii wide fullword
        $pos11 = "NtQueryDirectoryFile" ascii wide fullword
        $pos12 = "RegCloseKey" ascii wide fullword
        $pos13 = "RegOpenKeyExA" ascii wide fullword
        $pos14 = "RegQueryValueExA" ascii wide fullword
        $pos15 = "RegQueryValueExW" ascii wide fullword
        $neg0 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0139 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoCreateInstance" ascii wide fullword
        $pos1 = "CoInitializeEx" ascii wide fullword
        $pos2 = "CoUninitialize" ascii wide fullword
        $pos3 = "GetNativeSystemInfo" ascii wide fullword
        $pos4 = "LdrLoadDll" ascii wide fullword
        $pos5 = "NtDelayExecution" ascii wide fullword
        $pos6 = "NtDeviceIoControlFile" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtQueryKey" ascii wide fullword
        $pos9 = "RegCloseKey" ascii wide fullword
        $pos10 = "RegQueryValueExW" ascii wide fullword
        $pos11 = "RegSetValueExW" ascii wide fullword
        $pos12 = "WSAStartup" ascii wide fullword
        $pos13 = "closesocket" ascii wide fullword
        $pos14 = "setsockopt" ascii wide fullword
        $pos15 = "socket" ascii wide fullword
        $neg0 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0140 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "FindFirstFileExW" ascii wide fullword
        $pos3 = "GetFileAttributesW" ascii wide fullword
        $pos4 = "GetFileInformationByHandle" ascii wide fullword
        $pos5 = "GetFileSize" ascii wide fullword
        $pos6 = "GetNativeSystemInfo" ascii wide fullword
        $pos7 = "GetSystemDirectoryW" ascii wide fullword
        $pos8 = "GetSystemInfo" ascii wide fullword
        $pos9 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos10 = "LdrGetDllHandle" ascii wide fullword
        $pos11 = "LdrLoadDll" ascii wide fullword
        $pos12 = "NtCreateMutant" ascii wide fullword
        $pos13 = "NtDuplicateObject" ascii wide fullword
        $pos14 = "NtOpenProcess" ascii wide fullword
        $pos15 = "NtProtectVirtualMemory" ascii wide fullword
        $pos16 = "NtQueryDirectoryFile" ascii wide fullword
        $pos17 = "NtQuerySystemInformation" ascii wide fullword
        $pos18 = "NtReadFile" ascii wide fullword
        $pos19 = "NtResumeThread" ascii wide fullword
        $pos20 = "RegCloseKey" ascii wide fullword
        $pos21 = "RegQueryValueExW" ascii wide fullword
        $pos22 = "SetErrorMode" ascii wide fullword
        $pos23 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtQueryKey" ascii wide fullword
        $neg1 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0141 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateThread" ascii wide fullword
        $pos2 = "CryptAcquireContextW" ascii wide fullword
        $pos3 = "GetFileAttributesW" ascii wide fullword
        $pos4 = "GetFileInformationByHandle" ascii wide fullword
        $pos5 = "GetFileSize" ascii wide fullword
        $pos6 = "GetSystemDirectoryW" ascii wide fullword
        $pos7 = "GetSystemInfo" ascii wide fullword
        $pos8 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos9 = "LdrGetDllHandle" ascii wide fullword
        $pos10 = "LdrLoadDll" ascii wide fullword
        $pos11 = "NtCreateMutant" ascii wide fullword
        $pos12 = "NtDelayExecution" ascii wide fullword
        $pos13 = "NtDuplicateObject" ascii wide fullword
        $pos14 = "NtOpenFile" ascii wide fullword
        $pos15 = "NtOpenProcess" ascii wide fullword
        $pos16 = "NtProtectVirtualMemory" ascii wide fullword
        $pos17 = "NtQueryDirectoryFile" ascii wide fullword
        $pos18 = "NtQueryKey" ascii wide fullword
        $pos19 = "NtQuerySystemInformation" ascii wide fullword
        $pos20 = "NtReadFile" ascii wide fullword
        $pos21 = "NtResumeThread" ascii wide fullword
        $pos22 = "RegCloseKey" ascii wide fullword
        $pos23 = "RegQueryValueExW" ascii wide fullword
        $pos24 = "SetErrorMode" ascii wide fullword
        $pos25 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0142 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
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
        $pos3 = "GetFileAttributesW" ascii wide fullword
        $pos4 = "GetFileInformationByHandle" ascii wide fullword
        $pos5 = "GetFileSize" ascii wide fullword
        $pos6 = "GetSystemDirectoryW" ascii wide fullword
        $pos7 = "GetSystemInfo" ascii wide fullword
        $pos8 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos9 = "LdrGetDllHandle" ascii wide fullword
        $pos10 = "LdrLoadDll" ascii wide fullword
        $pos11 = "NtCreateMutant" ascii wide fullword
        $pos12 = "NtDuplicateObject" ascii wide fullword
        $pos13 = "NtOpenFile" ascii wide fullword
        $pos14 = "NtOpenProcess" ascii wide fullword
        $pos15 = "NtProtectVirtualMemory" ascii wide fullword
        $pos16 = "NtQueryDirectoryFile" ascii wide fullword
        $pos17 = "NtQueryInformationFile" ascii wide fullword
        $pos18 = "NtQueryKey" ascii wide fullword
        $pos19 = "NtQuerySystemInformation" ascii wide fullword
        $pos20 = "NtReadFile" ascii wide fullword
        $pos21 = "NtResumeThread" ascii wide fullword
        $pos22 = "NtSetInformationFile" ascii wide fullword
        $pos23 = "RegQueryValueExW" ascii wide fullword
        $pos24 = "SetErrorMode" ascii wide fullword
        $pos25 = "SetUnhandledExceptionFilter" ascii wide fullword
        $neg0 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Delta_d2_0143 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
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
        $pos2 = "CoUninitialize" ascii wide fullword
        $pos3 = "CreateActCtxW" ascii wide fullword
        $pos4 = "CreateDirectoryW" ascii wide fullword
        $pos5 = "CreateThread" ascii wide fullword
        $pos6 = "DeleteFileW" ascii wide fullword
        $pos7 = "FindFirstFileExW" ascii wide fullword
        $pos8 = "FindResourceExW" ascii wide fullword
        $pos9 = "GetFileAttributesW" ascii wide fullword
        $pos10 = "GetFileInformationByHandleEx" ascii wide fullword
        $pos11 = "GetFileSize" ascii wide fullword
        $pos12 = "GetNativeSystemInfo" ascii wide fullword
        $pos13 = "GetSystemDirectoryW" ascii wide fullword
        $pos14 = "GetSystemMetrics" ascii wide fullword
        $pos15 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos16 = "GetTempPathW" ascii wide fullword
        $pos17 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $pos18 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $pos19 = "LdrGetDllHandle" ascii wide fullword
        $pos20 = "LdrLoadDll" ascii wide fullword
        $pos21 = "LoadResource" ascii wide fullword
        $pos22 = "LoadStringW" ascii wide fullword
        $pos23 = "NtCreateMutant" ascii wide fullword
        $pos24 = "NtDelayExecution" ascii wide fullword
        $pos25 = "NtDuplicateObject" ascii wide fullword
        $pos26 = "NtOpenFile" ascii wide fullword
        $pos27 = "NtOpenProcess" ascii wide fullword
        $pos28 = "NtProtectVirtualMemory" ascii wide fullword
        $pos29 = "NtQueryAttributesFile" ascii wide fullword
        $pos30 = "NtQueryDirectoryFile" ascii wide fullword
        $pos31 = "NtQueryInformationFile" ascii wide fullword
        $pos32 = "NtQuerySystemInformation" ascii wide fullword
        $pos33 = "NtReadFile" ascii wide fullword
        $pos34 = "NtWriteFile" ascii wide fullword
        $pos35 = "OleInitialize" ascii wide fullword
        $pos36 = "RegCloseKey" ascii wide fullword
        $pos37 = "RegEnumKeyW" ascii wide fullword
        $pos38 = "RegOpenKeyExA" ascii wide fullword
        $pos39 = "RegQueryValueExA" ascii wide fullword
        $pos40 = "RegQueryValueExW" ascii wide fullword
        $pos41 = "SHGetFolderPathW" ascii wide fullword
        $pos42 = "SetErrorMode" ascii wide fullword
        $neg0 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_syeda_2024_Gamma_d2_0144 {
    meta:
        source = "syeda_2024"
        generated_utc = "2026-11-29T12:21:55Z"
        model_version = "APIARY-Baseline"
        category = "Gamma"
        train_support = 17
        val_precision = "0.9444"
        val_fp = 1
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "CoInitializeEx" ascii wide fullword
        $pos1 = "CreateActCtxW" ascii wide fullword
        $pos2 = "CreateThread" ascii wide fullword
        $pos3 = "FindResourceExW" ascii wide fullword
        $pos4 = "GetFileAttributesW" ascii wide fullword
        $pos5 = "GetFileInformationByHandle" ascii wide fullword
        $pos6 = "GetFileSize" ascii wide fullword
        $pos7 = "GetSystemDirectoryW" ascii wide fullword
        $pos8 = "GetSystemInfo" ascii wide fullword
        $pos9 = "GetSystemMetrics" ascii wide fullword
        $pos10 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $pos11 = "LdrGetDllHandle" ascii wide fullword
        $pos12 = "LdrLoadDll" ascii wide fullword
        $pos13 = "NtCreateMutant" ascii wide fullword
        $pos14 = "NtDuplicateObject" ascii wide fullword
        $pos15 = "NtOpenFile" ascii wide fullword
        $pos16 = "NtOpenProcess" ascii wide fullword
        $pos17 = "NtProtectVirtualMemory" ascii wide fullword
        $pos18 = "NtQueryDirectoryFile" ascii wide fullword
        $pos19 = "NtQueryInformationFile" ascii wide fullword
        $pos20 = "NtQueryKey" ascii wide fullword
        $pos21 = "NtQuerySystemInformation" ascii wide fullword
        $pos22 = "NtReadFile" ascii wide fullword
        $pos23 = "NtResumeThread" ascii wide fullword
        $pos24 = "RegCloseKey" ascii wide fullword
        $pos25 = "RegQueryValueExW" ascii wide fullword
        $pos26 = "SHGetFolderPathW" ascii wide fullword
        $pos27 = "SetErrorMode" ascii wide fullword
        $pos28 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of ($pos*)
}
