/*
 * APIARY-Baseline Automatic YARA Rule Set (DT135)
 * Source Dataset: kim_2018 | Generated UTC: 2026-11-29T12:21:20Z
 * Config Hash: c9cd72b4f2d7 | d_MIN = 2 | k_ratio = 0.85
 * Rules: Raw=92 -> Final=49 (-46.74%)
 * M2 Softened=0, DeltaPruned=0 | M3 ValPruned=0, SetCoverDropped=0
 */


rule APIARYM_kim_2018_Lambda_d2_0001 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtFlushInstructionCache" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0002 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtGetContextThread" ascii wide fullword
        $pos1 = "NtResumeProcess" ascii wide fullword
        $pos2 = "NtSetContextThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0003 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "NtOpenProcess" ascii wide fullword
        $pos2 = "NtOpenThread" ascii wide fullword
        $pos3 = "NtQueueApcThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0004 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtCreateNamedPipeFile" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtOpenProcess" ascii wide fullword
        $pos3 = "NtOpenThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0005 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtOpenProcess" ascii wide fullword
        $pos3 = "NtOpenThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0006 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtCreateUserProcess" ascii wide fullword
        $pos1 = "NtGetContextThread" ascii wide fullword
        $pos2 = "NtOpenThread" ascii wide fullword
        $pos3 = "NtReadVirtualMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0007 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtOpenThread" ascii wide fullword
        $pos3 = "NtReadVirtualMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0008 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheckByType" ascii wide fullword
        $pos1 = "NtAlpcQueryInformationMessage" ascii wide fullword
        $pos2 = "NtOpenThread" ascii wide fullword
        $pos3 = "NtQueueApcThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0009 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $pos1 = "NtCreateUserProcess" ascii wide fullword
        $pos2 = "NtOpenProcess" ascii wide fullword
        $pos3 = "NtOpenThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0010 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtGetContextThread" ascii wide fullword
        $pos1 = "NtGetNlsSectionPtr" ascii wide fullword
        $pos2 = "NtOpenThread" ascii wide fullword
        $pos3 = "NtReadVirtualMemory" ascii wide fullword
        $pos4 = "NtReleaseSemaphore" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0011 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtCreateUserProcess" ascii wide fullword
        $pos1 = "NtGetContextThread" ascii wide fullword
        $pos2 = "NtOpenProcess" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtWow64WriteVirtualMemory64" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0012 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAlpcConnectPort" ascii wide fullword
        $pos1 = "NtGetContextThread" ascii wide fullword
        $pos2 = "NtOpenEvent" ascii wide fullword
        $pos3 = "NtQueryEvent" ascii wide fullword
        $pos4 = "NtReadVirtualMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0013 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtCreateUserProcess" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtGetNlsSectionPtr" ascii wide fullword
        $pos3 = "NtOpenProcess" ascii wide fullword
        $pos4 = "NtTerminateThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0014 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAlpcConnectPort" ascii wide fullword
        $pos1 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtOpenProcess" ascii wide fullword
        $pos4 = "NtQueryDefaultLocale" ascii wide fullword
        $pos5 = "NtTerminateThread" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d2_0015 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAlpcQueryInformationMessage" ascii wide fullword
        $pos1 = "NtCreateNamedPipeFile" ascii wide fullword
        $pos2 = "NtLockFile" ascii wide fullword
        $pos3 = "NtOpenThread" ascii wide fullword
        $pos4 = "NtQueueApcThread" ascii wide fullword
        $pos5 = "NtUnlockFile" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Delta_d2_0016 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "NtOpenProcess" ascii wide fullword
        $pos2 = "NtReadVirtualMemory" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0017 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtOpenMutant" ascii wide fullword
        $pos1 = "NtOpenProcess" ascii wide fullword
        $pos2 = "NtQueryInformationFile" ascii wide fullword
        $pos3 = "NtQuerySecurityObject" ascii wide fullword
        $pos4 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtOpenKeyEx" ascii wide fullword
        $neg1 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0018 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtCreateSemaphore" ascii wide fullword
        $pos1 = "NtOpenMutant" ascii wide fullword
        $pos2 = "NtOpenProcess" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtQuerySecurityObject" ascii wide fullword
        $pos5 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtOpenKeyEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0019 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "NtOpenMutant" ascii wide fullword
        $pos2 = "NtOpenProcess" ascii wide fullword
        $pos3 = "NtQueryInformationFile" ascii wide fullword
        $pos4 = "NtQuerySecurityObject" ascii wide fullword
        $pos5 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtWaitForSingleObject" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0020 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenEvent" ascii wide fullword
        $pos4 = "NtOpenKeyEx" ascii wide fullword
        $pos5 = "NtQueryInformationJobObject" ascii wide fullword
        $pos6 = "NtQueryKey" ascii wide fullword
        $pos7 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
        $neg1 = "NtSetInformationThread" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0021 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenKeyEx" ascii wide fullword
        $pos4 = "NtOpenMutant" ascii wide fullword
        $pos5 = "NtOpenProcess" ascii wide fullword
        $pos6 = "NtQueryInformationFile" ascii wide fullword
        $pos7 = "NtQueryInformationJobObject" ascii wide fullword
        $pos8 = "NtQuerySecurityObject" ascii wide fullword
        $pos9 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtOpenEvent" ascii wide fullword
        $neg1 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0022 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 27
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenKeyEx" ascii wide fullword
        $pos4 = "NtOpenMutant" ascii wide fullword
        $pos5 = "NtOpenProcess" ascii wide fullword
        $pos6 = "NtQueryDefaultLocale" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0023 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 26
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenEvent" ascii wide fullword
        $pos4 = "NtOpenKeyEx" ascii wide fullword
        $pos5 = "NtOpenMutant" ascii wide fullword
        $pos6 = "NtOpenProcess" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
        $neg1 = "NtSetInformationThread" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0024 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtConnectPort" ascii wide fullword
        $pos2 = "NtCreateSemaphore" ascii wide fullword
        $pos3 = "NtDuplicateToken" ascii wide fullword
        $pos4 = "NtMapCMFModule" ascii wide fullword
        $pos5 = "NtOpenEvent" ascii wide fullword
        $pos6 = "NtOpenKeyEx" ascii wide fullword
        $pos7 = "NtQueryInformationJobObject" ascii wide fullword
        $pos8 = "NtQueryTimerResolution" ascii wide fullword
        $pos9 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos10 = "NtResumeThread" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0025 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateUserProcess" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenKeyEx" ascii wide fullword
        $pos4 = "NtQueryDefaultLocale" ascii wide fullword
        $pos5 = "NtQueryInformationFile" ascii wide fullword
        $pos6 = "NtQueryInformationJobObject" ascii wide fullword
        $pos7 = "NtSetInformationFile" ascii wide fullword
        $pos8 = "NtSetInformationThread" ascii wide fullword
        $pos9 = "NtTerminateProcess" ascii wide fullword
        $pos10 = "NtUnmapViewOfSection" ascii wide fullword
        $pos11 = "NtWriteFile" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0026 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenEvent" ascii wide fullword
        $pos4 = "NtOpenKeyEx" ascii wide fullword
        $pos5 = "NtOpenMutant" ascii wide fullword
        $pos6 = "NtOpenProcess" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtQueryTimerResolution" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0027 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenEvent" ascii wide fullword
        $pos4 = "NtOpenKeyEx" ascii wide fullword
        $pos5 = "NtOpenMutant" ascii wide fullword
        $pos6 = "NtOpenProcess" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQueryKey" ascii wide fullword
        $pos10 = "NtQuerySecurityObject" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
        $neg1 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0028 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenEvent" ascii wide fullword
        $pos4 = "NtOpenKeyEx" ascii wide fullword
        $pos5 = "NtOpenMutant" ascii wide fullword
        $pos6 = "NtOpenProcess" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtSetInformationThread" ascii wide fullword
        $pos11 = "NtTerminateProcess" ascii wide fullword
        $pos12 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
        $neg1 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0029 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtConnectPort" ascii wide fullword
        $pos2 = "NtCreateMutant" ascii wide fullword
        $pos3 = "NtCreateSemaphore" ascii wide fullword
        $pos4 = "NtDuplicateToken" ascii wide fullword
        $pos5 = "NtOpenEvent" ascii wide fullword
        $pos6 = "NtOpenKeyEx" ascii wide fullword
        $pos7 = "NtOpenMutant" ascii wide fullword
        $pos8 = "NtQueryDefaultLocale" ascii wide fullword
        $pos9 = "NtQueryInformationJobObject" ascii wide fullword
        $pos10 = "NtReleaseMutant" ascii wide fullword
        $pos11 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos12 = "NtUnmapViewOfSection" ascii wide fullword
        $pos13 = "NtWaitForSingleObject" ascii wide fullword
        $pos14 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $neg0 = "NtQueryKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0030 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtConnectPort" ascii wide fullword
        $pos2 = "NtCreateSemaphore" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtDuplicateToken" ascii wide fullword
        $pos5 = "NtMapCMFModule" ascii wide fullword
        $pos6 = "NtOpenEvent" ascii wide fullword
        $pos7 = "NtOpenKeyEx" ascii wide fullword
        $pos8 = "NtOpenMutant" ascii wide fullword
        $pos9 = "NtOpenProcess" ascii wide fullword
        $pos10 = "NtQueryInformationFile" ascii wide fullword
        $pos11 = "NtQueryInformationJobObject" ascii wide fullword
        $pos12 = "NtQuerySecurityObject" ascii wide fullword
        $pos13 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos14 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0031 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtDuplicateToken" ascii wide fullword
        $pos4 = "NtOpenKeyEx" ascii wide fullword
        $pos5 = "NtOpenMutant" ascii wide fullword
        $pos6 = "NtOpenProcess" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtQueryTimerResolution" ascii wide fullword
        $pos11 = "NtSetInformationFile" ascii wide fullword
        $pos12 = "NtSetInformationThread" ascii wide fullword
        $pos13 = "NtTerminateProcess" ascii wide fullword
        $pos14 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtWaitForMultipleObjects" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0032 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateSemaphore" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtMapCMFModule" ascii wide fullword
        $pos4 = "NtNotifyChangeKey" ascii wide fullword
        $pos5 = "NtOpenEvent" ascii wide fullword
        $pos6 = "NtOpenKeyEx" ascii wide fullword
        $pos7 = "NtOpenMutant" ascii wide fullword
        $pos8 = "NtOpenProcess" ascii wide fullword
        $pos9 = "NtQueryInformationFile" ascii wide fullword
        $pos10 = "NtQueryInformationJobObject" ascii wide fullword
        $pos11 = "NtQuerySecurityObject" ascii wide fullword
        $pos12 = "NtSetInformationFile" ascii wide fullword
        $pos13 = "NtUnmapViewOfSection" ascii wide fullword
        $pos14 = "NtWriteFile" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0033 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 14
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtConnectPort" ascii wide fullword
        $pos2 = "NtCreateSemaphore" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtDuplicateToken" ascii wide fullword
        $pos5 = "NtMapCMFModule" ascii wide fullword
        $pos6 = "NtOpenEvent" ascii wide fullword
        $pos7 = "NtOpenKeyEx" ascii wide fullword
        $pos8 = "NtOpenMutant" ascii wide fullword
        $pos9 = "NtOpenProcess" ascii wide fullword
        $pos10 = "NtQueryInformationFile" ascii wide fullword
        $pos11 = "NtQueryInformationJobObject" ascii wide fullword
        $pos12 = "NtQuerySecurityObject" ascii wide fullword
        $pos13 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos14 = "NtSetInformationThread" ascii wide fullword
        $pos15 = "NtTerminateProcess" ascii wide fullword
        $pos16 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtWaitForMultipleObjects" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0034 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAlpcConnectPort" ascii wide fullword
        $pos1 = "NtAlpcQueryInformation" ascii wide fullword
        $pos2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos3 = "NtCreateSemaphore" ascii wide fullword
        $pos4 = "NtDuplicateObject" ascii wide fullword
        $pos5 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos6 = "NtOpenEvent" ascii wide fullword
        $pos7 = "NtOpenKeyEx" ascii wide fullword
        $pos8 = "NtOpenMutant" ascii wide fullword
        $pos9 = "NtOpenProcess" ascii wide fullword
        $pos10 = "NtQueryDefaultLocale" ascii wide fullword
        $pos11 = "NtQueryInformationFile" ascii wide fullword
        $pos12 = "NtQuerySecurityObject" ascii wide fullword
        $pos13 = "NtTerminateProcess" ascii wide fullword
        $pos14 = "NtUnmapViewOfSection" ascii wide fullword
        $pos15 = "NtWaitForSingleObject" ascii wide fullword
        $pos16 = "NtWriteFile" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0035 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtConnectPort" ascii wide fullword
        $pos2 = "NtCreateSemaphore" ascii wide fullword
        $pos3 = "NtDuplicateToken" ascii wide fullword
        $pos4 = "NtOpenEvent" ascii wide fullword
        $pos5 = "NtOpenKeyEx" ascii wide fullword
        $pos6 = "NtOpenMutant" ascii wide fullword
        $pos7 = "NtOpenProcess" ascii wide fullword
        $pos8 = "NtQueryInformationFile" ascii wide fullword
        $pos9 = "NtQueryInformationJobObject" ascii wide fullword
        $pos10 = "NtQuerySecurityObject" ascii wide fullword
        $pos11 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos12 = "NtResumeThread" ascii wide fullword
        $pos13 = "NtSetInformationFile" ascii wide fullword
        $pos14 = "NtSetInformationThread" ascii wide fullword
        $pos15 = "NtTerminateProcess" ascii wide fullword
        $pos16 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0036 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAlpcQueryInformation" ascii wide fullword
        $pos2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos3 = "NtCreateSemaphore" ascii wide fullword
        $pos4 = "NtDuplicateObject" ascii wide fullword
        $pos5 = "NtDuplicateToken" ascii wide fullword
        $pos6 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos7 = "NtNotifyChangeKey" ascii wide fullword
        $pos8 = "NtOpenEvent" ascii wide fullword
        $pos9 = "NtOpenKeyEx" ascii wide fullword
        $pos10 = "NtOpenMutant" ascii wide fullword
        $pos11 = "NtOpenProcess" ascii wide fullword
        $pos12 = "NtQueryEvent" ascii wide fullword
        $pos13 = "NtQueryInformationFile" ascii wide fullword
        $pos14 = "NtQueryInformationJobObject" ascii wide fullword
        $pos15 = "NtQuerySecurityObject" ascii wide fullword
        $pos16 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0037 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAllocateLocallyUniqueId" ascii wide fullword
        $pos2 = "NtAlpcQueryInformation" ascii wide fullword
        $pos3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos4 = "NtConnectPort" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtCreateSemaphore" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtDuplicateToken" ascii wide fullword
        $pos9 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos10 = "NtOpenEvent" ascii wide fullword
        $pos11 = "NtOpenKeyEx" ascii wide fullword
        $pos12 = "NtQueryDefaultLocale" ascii wide fullword
        $pos13 = "NtQueryInformationJobObject" ascii wide fullword
        $pos14 = "NtQuerySecurityObject" ascii wide fullword
        $pos15 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos16 = "NtUnmapViewOfSection" ascii wide fullword
        $pos17 = "NtWaitForSingleObject" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0038 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAlpcConnectPort" ascii wide fullword
        $pos2 = "NtAlpcQueryInformation" ascii wide fullword
        $pos3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos4 = "NtCreateSemaphore" ascii wide fullword
        $pos5 = "NtDuplicateObject" ascii wide fullword
        $pos6 = "NtDuplicateToken" ascii wide fullword
        $pos7 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos8 = "NtOpenEvent" ascii wide fullword
        $pos9 = "NtOpenKeyEx" ascii wide fullword
        $pos10 = "NtOpenMutant" ascii wide fullword
        $pos11 = "NtOpenProcess" ascii wide fullword
        $pos12 = "NtQueryInformationFile" ascii wide fullword
        $pos13 = "NtQueryInformationJobObject" ascii wide fullword
        $pos14 = "NtQuerySecurityObject" ascii wide fullword
        $pos15 = "NtSetInformationFile" ascii wide fullword
        $pos16 = "NtSetInformationThread" ascii wide fullword
        $pos17 = "NtTerminateProcess" ascii wide fullword
        $pos18 = "NtUnmapViewOfSection" ascii wide fullword
        $pos19 = "NtWaitForSingleObject" ascii wide fullword
        $neg0 = "NtQueryKey" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0039 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtConnectPort" ascii wide fullword
        $pos2 = "NtCreateMutant" ascii wide fullword
        $pos3 = "NtCreateSemaphore" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtDeleteAtom" ascii wide fullword
        $pos6 = "NtDuplicateToken" ascii wide fullword
        $pos7 = "NtMapCMFModule" ascii wide fullword
        $pos8 = "NtOpenEvent" ascii wide fullword
        $pos9 = "NtOpenKeyEx" ascii wide fullword
        $pos10 = "NtOpenMutant" ascii wide fullword
        $pos11 = "NtOpenProcess" ascii wide fullword
        $pos12 = "NtQueryInformationAtom" ascii wide fullword
        $pos13 = "NtQueryInformationFile" ascii wide fullword
        $pos14 = "NtQueryInformationJobObject" ascii wide fullword
        $pos15 = "NtQuerySecurityObject" ascii wide fullword
        $pos16 = "NtReleaseMutant" ascii wide fullword
        $pos17 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos18 = "NtUnmapViewOfSection" ascii wide fullword
        $pos19 = "NtWaitForSingleObject" ascii wide fullword
        $pos20 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0040 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAlpcConnectPort" ascii wide fullword
        $pos2 = "NtAlpcQueryInformation" ascii wide fullword
        $pos3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos4 = "NtCreateSemaphore" ascii wide fullword
        $pos5 = "NtDuplicateObject" ascii wide fullword
        $pos6 = "NtDuplicateToken" ascii wide fullword
        $pos7 = "NtFsControlFile" ascii wide fullword
        $pos8 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos9 = "NtNotifyChangeKey" ascii wide fullword
        $pos10 = "NtOpenEvent" ascii wide fullword
        $pos11 = "NtOpenKeyEx" ascii wide fullword
        $pos12 = "NtOpenMutant" ascii wide fullword
        $pos13 = "NtOpenProcess" ascii wide fullword
        $pos14 = "NtQueryInformationFile" ascii wide fullword
        $pos15 = "NtQueryInformationJobObject" ascii wide fullword
        $pos16 = "NtQuerySecurityObject" ascii wide fullword
        $pos17 = "NtSetInformationThread" ascii wide fullword
        $pos18 = "NtTerminateProcess" ascii wide fullword
        $pos19 = "NtUnmapViewOfSection" ascii wide fullword
        $pos20 = "NtWaitForSingleObject" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0041 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtConnectPort" ascii wide fullword
        $pos2 = "NtCreateMutant" ascii wide fullword
        $pos3 = "NtCreateSemaphore" ascii wide fullword
        $pos4 = "NtDuplicateToken" ascii wide fullword
        $pos5 = "NtMapCMFModule" ascii wide fullword
        $pos6 = "NtOpenEvent" ascii wide fullword
        $pos7 = "NtOpenKeyEx" ascii wide fullword
        $pos8 = "NtOpenMutant" ascii wide fullword
        $pos9 = "NtOpenProcess" ascii wide fullword
        $pos10 = "NtQueryInformationFile" ascii wide fullword
        $pos11 = "NtQueryInformationJobObject" ascii wide fullword
        $pos12 = "NtQueryKey" ascii wide fullword
        $pos13 = "NtQuerySecurityObject" ascii wide fullword
        $pos14 = "NtQueryTimerResolution" ascii wide fullword
        $pos15 = "NtReleaseMutant" ascii wide fullword
        $pos16 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos17 = "NtSetInformationThread" ascii wide fullword
        $pos18 = "NtTerminateProcess" ascii wide fullword
        $pos19 = "NtUnmapViewOfSection" ascii wide fullword
        $pos20 = "NtWaitForSingleObject" ascii wide fullword
        $pos21 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $neg0 = "NtFindAtom" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0042 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAlpcConnectPort" ascii wide fullword
        $pos2 = "NtAlpcSetInformation" ascii wide fullword
        $pos3 = "NtCreateSemaphore" ascii wide fullword
        $pos4 = "NtDuplicateObject" ascii wide fullword
        $pos5 = "NtDuplicateToken" ascii wide fullword
        $pos6 = "NtMapCMFModule" ascii wide fullword
        $pos7 = "NtNotifyChangeKey" ascii wide fullword
        $pos8 = "NtOpenKeyEx" ascii wide fullword
        $pos9 = "NtOpenMutant" ascii wide fullword
        $pos10 = "NtOpenProcess" ascii wide fullword
        $pos11 = "NtQueryInformationFile" ascii wide fullword
        $pos12 = "NtQueryInformationJobObject" ascii wide fullword
        $pos13 = "NtQuerySecurityObject" ascii wide fullword
        $pos14 = "NtReleaseWorkerFactoryWorker" ascii wide fullword
        $pos15 = "NtSetInformationThread" ascii wide fullword
        $pos16 = "NtTerminateProcess" ascii wide fullword
        $pos17 = "NtUnmapViewOfSection" ascii wide fullword
        $pos18 = "NtWaitForSingleObject" ascii wide fullword
        $pos19 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $pos20 = "NtWorkerFactoryWorkerReady" ascii wide fullword
        $pos21 = "NtWriteFile" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0043 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAlpcConnectPort" ascii wide fullword
        $pos2 = "NtAlpcQueryInformation" ascii wide fullword
        $pos3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos4 = "NtCreateSemaphore" ascii wide fullword
        $pos5 = "NtDuplicateObject" ascii wide fullword
        $pos6 = "NtDuplicateToken" ascii wide fullword
        $pos7 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos8 = "NtMapCMFModule" ascii wide fullword
        $pos9 = "NtOpenEvent" ascii wide fullword
        $pos10 = "NtOpenKeyEx" ascii wide fullword
        $pos11 = "NtOpenMutant" ascii wide fullword
        $pos12 = "NtOpenProcess" ascii wide fullword
        $pos13 = "NtQueryInformationFile" ascii wide fullword
        $pos14 = "NtQueryInformationJobObject" ascii wide fullword
        $pos15 = "NtQuerySecurityObject" ascii wide fullword
        $pos16 = "NtQueryTimerResolution" ascii wide fullword
        $pos17 = "NtSetInformationFile" ascii wide fullword
        $pos18 = "NtSetInformationThread" ascii wide fullword
        $pos19 = "NtTerminateProcess" ascii wide fullword
        $pos20 = "NtUnmapViewOfSection" ascii wide fullword
        $pos21 = "NtWaitForSingleObject" ascii wide fullword
        $neg0 = "NtWaitForMultipleObjects" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0044 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtConnectPort" ascii wide fullword
        $pos2 = "NtCreateMutant" ascii wide fullword
        $pos3 = "NtCreateSemaphore" ascii wide fullword
        $pos4 = "NtDelayExecution" ascii wide fullword
        $pos5 = "NtDeleteAtom" ascii wide fullword
        $pos6 = "NtDuplicateToken" ascii wide fullword
        $pos7 = "NtFindAtom" ascii wide fullword
        $pos8 = "NtMapCMFModule" ascii wide fullword
        $pos9 = "NtOpenEvent" ascii wide fullword
        $pos10 = "NtOpenKeyEx" ascii wide fullword
        $pos11 = "NtOpenMutant" ascii wide fullword
        $pos12 = "NtQueryInformationFile" ascii wide fullword
        $pos13 = "NtQueryInformationJobObject" ascii wide fullword
        $pos14 = "NtQueryKey" ascii wide fullword
        $pos15 = "NtQueryTimerResolution" ascii wide fullword
        $pos16 = "NtReleaseMutant" ascii wide fullword
        $pos17 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos18 = "NtSetInformationThread" ascii wide fullword
        $pos19 = "NtTerminateProcess" ascii wide fullword
        $pos20 = "NtUnmapViewOfSection" ascii wide fullword
        $pos21 = "NtWaitForSingleObject" ascii wide fullword
        $pos22 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0045 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAdjustPrivilegesToken" ascii wide fullword
        $pos2 = "NtAlpcConnectPort" ascii wide fullword
        $pos3 = "NtAlpcQueryInformation" ascii wide fullword
        $pos4 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos5 = "NtCreateSemaphore" ascii wide fullword
        $pos6 = "NtCreateUserProcess" ascii wide fullword
        $pos7 = "NtDuplicateObject" ascii wide fullword
        $pos8 = "NtDuplicateToken" ascii wide fullword
        $pos9 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos10 = "NtOpenEvent" ascii wide fullword
        $pos11 = "NtOpenKeyEx" ascii wide fullword
        $pos12 = "NtOpenMutant" ascii wide fullword
        $pos13 = "NtOpenProcess" ascii wide fullword
        $pos14 = "NtQueryInformationFile" ascii wide fullword
        $pos15 = "NtQueryInformationJobObject" ascii wide fullword
        $pos16 = "NtQueryKey" ascii wide fullword
        $pos17 = "NtQuerySecurityObject" ascii wide fullword
        $pos18 = "NtResumeThread" ascii wide fullword
        $pos19 = "NtSetInformationThread" ascii wide fullword
        $pos20 = "NtTerminateProcess" ascii wide fullword
        $pos21 = "NtUnmapViewOfSection" ascii wide fullword
        $pos22 = "NtWaitForSingleObject" ascii wide fullword
        $pos23 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $pos24 = "NtWriteVirtualMemory" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0046 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAlpcConnectPort" ascii wide fullword
        $pos2 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $pos3 = "NtAlpcQueryInformation" ascii wide fullword
        $pos4 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos5 = "NtCreateMutant" ascii wide fullword
        $pos6 = "NtCreateSemaphore" ascii wide fullword
        $pos7 = "NtDelayExecution" ascii wide fullword
        $pos8 = "NtDuplicateObject" ascii wide fullword
        $pos9 = "NtDuplicateToken" ascii wide fullword
        $pos10 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos11 = "NtMapCMFModule" ascii wide fullword
        $pos12 = "NtNotifyChangeKey" ascii wide fullword
        $pos13 = "NtOpenEvent" ascii wide fullword
        $pos14 = "NtOpenKeyEx" ascii wide fullword
        $pos15 = "NtOpenMutant" ascii wide fullword
        $pos16 = "NtOpenProcess" ascii wide fullword
        $pos17 = "NtQueryDirectoryFile" ascii wide fullword
        $pos18 = "NtQueryInformationFile" ascii wide fullword
        $pos19 = "NtQueryInformationJobObject" ascii wide fullword
        $pos20 = "NtQuerySecurityObject" ascii wide fullword
        $pos21 = "NtReleaseMutant" ascii wide fullword
        $pos22 = "NtSetInformationFile" ascii wide fullword
        $pos23 = "NtSetInformationThread" ascii wide fullword
        $pos24 = "NtUnmapViewOfSection" ascii wide fullword
        $pos25 = "NtWaitForSingleObject" ascii wide fullword
        $pos26 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $pos27 = "NtWorkerFactoryWorkerReady" ascii wide fullword
        $pos28 = "NtWriteFile" ascii wide fullword
        $neg0 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0047 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAccessCheckByType" ascii wide fullword
        $pos2 = "NtAlpcAcceptConnectPort" ascii wide fullword
        $pos3 = "NtAlpcConnectPort" ascii wide fullword
        $pos4 = "NtAlpcCreatePort" ascii wide fullword
        $pos5 = "NtAlpcCreatePortSection" ascii wide fullword
        $pos6 = "NtAlpcCreateSectionView" ascii wide fullword
        $pos7 = "NtAlpcDeletePortSection" ascii wide fullword
        $pos8 = "NtAlpcDeleteSectionView" ascii wide fullword
        $pos9 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $pos10 = "NtAlpcQueryInformation" ascii wide fullword
        $pos11 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos12 = "NtAlpcSetInformation" ascii wide fullword
        $pos13 = "NtCreateMutant" ascii wide fullword
        $pos14 = "NtCreateSemaphore" ascii wide fullword
        $pos15 = "NtCreateTimer" ascii wide fullword
        $pos16 = "NtDuplicateObject" ascii wide fullword
        $pos17 = "NtDuplicateToken" ascii wide fullword
        $pos18 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos19 = "NtImpersonateAnonymousToken" ascii wide fullword
        $pos20 = "NtOpenEvent" ascii wide fullword
        $pos21 = "NtOpenKeyEx" ascii wide fullword
        $pos22 = "NtQueryInformationJobObject" ascii wide fullword
        $pos23 = "NtQueryKey" ascii wide fullword
        $pos24 = "NtQuerySecurityObject" ascii wide fullword
        $pos25 = "NtSetInformationThread" ascii wide fullword
        $pos26 = "NtSetTimerEx" ascii wide fullword
        $pos27 = "NtUnmapViewOfSection" ascii wide fullword
        $pos28 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $pos29 = "NtWorkerFactoryWorkerReady" ascii wide fullword
        $pos30 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0048 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAccessCheckByType" ascii wide fullword
        $pos2 = "NtAlpcAcceptConnectPort" ascii wide fullword
        $pos3 = "NtAlpcConnectPort" ascii wide fullword
        $pos4 = "NtAlpcCreatePort" ascii wide fullword
        $pos5 = "NtAlpcQueryInformation" ascii wide fullword
        $pos6 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $pos7 = "NtAlpcSetInformation" ascii wide fullword
        $pos8 = "NtConnectPort" ascii wide fullword
        $pos9 = "NtCreateMutant" ascii wide fullword
        $pos10 = "NtCreateSemaphore" ascii wide fullword
        $pos11 = "NtCreateTimer" ascii wide fullword
        $pos12 = "NtDuplicateObject" ascii wide fullword
        $pos13 = "NtDuplicateToken" ascii wide fullword
        $pos14 = "NtGetCurrentProcessorNumber" ascii wide fullword
        $pos15 = "NtImpersonateAnonymousToken" ascii wide fullword
        $pos16 = "NtNotifyChangeKey" ascii wide fullword
        $pos17 = "NtOpenEvent" ascii wide fullword
        $pos18 = "NtOpenKeyEx" ascii wide fullword
        $pos19 = "NtQueryInformationFile" ascii wide fullword
        $pos20 = "NtQueryInformationJobObject" ascii wide fullword
        $pos21 = "NtQueryKey" ascii wide fullword
        $pos22 = "NtQuerySecurityObject" ascii wide fullword
        $pos23 = "NtReleaseMutant" ascii wide fullword
        $pos24 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos25 = "NtSetInformationFile" ascii wide fullword
        $pos26 = "NtSetInformationThread" ascii wide fullword
        $pos27 = "NtSetTimerEx" ascii wide fullword
        $pos28 = "NtTerminateProcess" ascii wide fullword
        $pos29 = "NtUnmapViewOfSection" ascii wide fullword
        $pos30 = "NtWaitForMultipleObjects" ascii wide fullword
        $pos31 = "NtWaitForSingleObject" ascii wide fullword
        $pos32 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $pos33 = "NtWorkerFactoryWorkerReady" ascii wide fullword
        $pos34 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d2_0049 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:20Z"
        model_version = "APIARY-Baseline"
        category = "Delta"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAllocateLocallyUniqueId" ascii wide fullword
        $pos2 = "NtConnectPort" ascii wide fullword
        $pos3 = "NtCreateMutant" ascii wide fullword
        $pos4 = "NtCreateSemaphore" ascii wide fullword
        $pos5 = "NtCreateUserProcess" ascii wide fullword
        $pos6 = "NtDuplicateObject" ascii wide fullword
        $pos7 = "NtDuplicateToken" ascii wide fullword
        $pos8 = "NtLockFile" ascii wide fullword
        $pos9 = "NtMapCMFModule" ascii wide fullword
        $pos10 = "NtOpenEvent" ascii wide fullword
        $pos11 = "NtOpenKeyEx" ascii wide fullword
        $pos12 = "NtOpenMutant" ascii wide fullword
        $pos13 = "NtOpenProcess" ascii wide fullword
        $pos14 = "NtQueryDirectoryFile" ascii wide fullword
        $pos15 = "NtQueryFullAttributesFile" ascii wide fullword
        $pos16 = "NtQueryInformationFile" ascii wide fullword
        $pos17 = "NtQueryInformationJobObject" ascii wide fullword
        $pos18 = "NtQueryKey" ascii wide fullword
        $pos19 = "NtQuerySecurityObject" ascii wide fullword
        $pos20 = "NtReleaseWorkerFactoryWorker" ascii wide fullword
        $pos21 = "NtRequestWaitReplyPort" ascii wide fullword
        $pos22 = "NtResumeThread" ascii wide fullword
        $pos23 = "NtSetInformationFile" ascii wide fullword
        $pos24 = "NtSetInformationThread" ascii wide fullword
        $pos25 = "NtTerminateProcess" ascii wide fullword
        $pos26 = "NtUnlockFile" ascii wide fullword
        $pos27 = "NtUnmapViewOfSection" ascii wide fullword
        $pos28 = "NtWaitForSingleObject" ascii wide fullword
        $pos29 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $pos30 = "NtWorkerFactoryWorkerReady" ascii wide fullword
        $pos31 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $pos32 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $pos33 = "NtWriteFile" ascii wide fullword
        $pos34 = "NtWriteVirtualMemory" ascii wide fullword
        $neg0 = "NtWaitForMultipleObjects" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}
