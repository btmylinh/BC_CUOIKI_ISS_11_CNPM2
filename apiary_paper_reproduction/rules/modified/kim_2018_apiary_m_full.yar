/*
 * APIARY-M (M1+M2+M3) Automatic YARA Rule Set (DT135)
 * Source Dataset: kim_2018 | Generated UTC: 2026-11-29T12:21:54Z
 * Config Hash: aa737f3fe4a4 | d_MIN = 4 | k_ratio = 0.8
 * Rules: Raw=74 -> Final=18 (-75.68%)
 * M2 Softened=22, DeltaPruned=38 | M3 ValPruned=0, SetCoverDropped=36
 */


rule APIARYM_kim_2018_Delta_d4_0001 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 65
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "0.8000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtCreateFile" ascii wide fullword
        $pos1 = "NtCreateSection" ascii wide fullword
        $pos2 = "NtEnumerateValueKey" ascii wide fullword
        $pos3 = "NtOpenMutant" ascii wide fullword
        $pos4 = "NtOpenProcess" ascii wide fullword
        $pos5 = "NtQueryAttributesFile" ascii wide fullword
        $pos6 = "NtQueryInformationFile" ascii wide fullword
        $pos7 = "NtQuerySecurityObject" ascii wide fullword
        $pos8 = "NtQueryVirtualMemory" ascii wide fullword
        $pos9 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
        $neg1 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        8 of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d4_0002 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 56
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "0.8333"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateFile" ascii wide fullword
        $pos2 = "NtCreateSection" ascii wide fullword
        $pos3 = "NtDuplicateToken" ascii wide fullword
        $pos4 = "NtOpenMutant" ascii wide fullword
        $pos5 = "NtOpenProcess" ascii wide fullword
        $pos6 = "NtQueryAttributesFile" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtQueryVirtualMemory" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
        $neg1 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d4_0003 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 26
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateFile" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtDuplicateToken" ascii wide fullword
        $pos4 = "NtOpenMutant" ascii wide fullword
        $pos5 = "NtOpenProcess" ascii wide fullword
        $pos6 = "NtQueryInformationFile" ascii wide fullword
        $pos7 = "NtQueryInformationJobObject" ascii wide fullword
        $pos8 = "NtQuerySecurityObject" ascii wide fullword
        $pos9 = "NtQueryVirtualMemory" ascii wide fullword
        $pos10 = "NtResumeThread" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtFindAtom" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d4_0004 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 28
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "0.8333"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateUserProcess" ascii wide fullword
        $pos2 = "NtDuplicateToken" ascii wide fullword
        $pos3 = "NtOpenMutant" ascii wide fullword
        $pos4 = "NtOpenProcess" ascii wide fullword
        $pos5 = "NtQueryInformationFile" ascii wide fullword
        $pos6 = "NtQuerySecurityObject" ascii wide fullword
        $pos7 = "NtQueryVirtualMemory" ascii wide fullword
        $pos8 = "NtResumeThread" ascii wide fullword
        $pos9 = "NtUnmapViewOfSection" ascii wide fullword
        $pos10 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $pos11 = "NtWriteVirtualMemory" ascii wide fullword
        $neg0 = "NtReleaseMutant" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d4_0005 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 33
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtCreateFile" ascii wide fullword
        $pos1 = "NtCreateSection" ascii wide fullword
        $pos2 = "NtEnumerateValueKey" ascii wide fullword
        $pos3 = "NtIsUILanguageComitted" ascii wide fullword
        $pos4 = "NtOpenMutant" ascii wide fullword
        $pos5 = "NtOpenProcess" ascii wide fullword
        $pos6 = "NtQueryAttributesFile" ascii wide fullword
        $pos7 = "NtQueryDefaultLocale" ascii wide fullword
        $pos8 = "NtQueryInformationFile" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtQueryVirtualMemory" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Lambda_d4_0006 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $pos1 = "NtCreateUserProcess" ascii wide fullword
        $pos2 = "NtOpenMutant" ascii wide fullword
        $pos3 = "NtOpenProcess" ascii wide fullword
        $pos4 = "NtOpenThread" ascii wide fullword
        $pos5 = "NtQueryInformationFile" ascii wide fullword
        $pos6 = "NtQuerySecurityObject" ascii wide fullword
        $pos7 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $pos8 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Delta_d4_0007 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 17
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateFile" ascii wide fullword
        $pos2 = "NtCreateSection" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtDuplicateToken" ascii wide fullword
        $pos5 = "NtOpenMutant" ascii wide fullword
        $pos6 = "NtQueryAttributesFile" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQueryTimerResolution" ascii wide fullword
        $pos10 = "NtQueryVirtualMemory" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtAlpcSetInformation" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d4_0008 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 30
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateFile" ascii wide fullword
        $pos2 = "NtCreateSection" ascii wide fullword
        $pos3 = "NtDuplicateToken" ascii wide fullword
        $pos4 = "NtOpenMutant" ascii wide fullword
        $pos5 = "NtOpenProcess" ascii wide fullword
        $pos6 = "NtQueryDefaultLocale" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtQueryVirtualMemory" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Lambda_d4_0009 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtFlushInstructionCache" ascii wide fullword
        $pos1 = "NtQueryVirtualMemory" ascii wide fullword
        $pos2 = "NtRaiseHardError" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Delta_d4_0010 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "NtOpenProcess" ascii wide fullword
        $pos2 = "NtQueryVirtualMemory" ascii wide fullword
        $neg0 = "NtDeviceIoControlFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Lambda_d4_0011 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "0.8889"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtDelayExecution" ascii wide fullword
        $pos1 = "NtGetContextThread" ascii wide fullword
        $pos2 = "NtLockFile" ascii wide fullword
        $pos3 = "NtQueryDefaultLocale" ascii wide fullword
        $pos4 = "NtQueryInformationFile" ascii wide fullword
        $pos5 = "NtQuerySecurityObject" ascii wide fullword
        $pos6 = "NtSetContextThread" ascii wide fullword
        $pos7 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $pos8 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        8 of ($pos*)
}

rule APIARYM_kim_2018_Delta_d4_0012 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAccessCheckByType" ascii wide fullword
        $pos2 = "NtAlpcAcceptConnectPort" ascii wide fullword
        $pos3 = "NtAlpcCreatePort" ascii wide fullword
        $pos4 = "NtAlpcSetInformation" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtCreateSection" ascii wide fullword
        $pos7 = "NtCreateTimer" ascii wide fullword
        $pos8 = "NtDeviceIoControlFile" ascii wide fullword
        $pos9 = "NtDuplicateToken" ascii wide fullword
        $pos10 = "NtEnumerateValueKey" ascii wide fullword
        $pos11 = "NtImpersonateAnonymousToken" ascii wide fullword
        $pos12 = "NtIsUILanguageComitted" ascii wide fullword
        $pos13 = "NtOpenMutant" ascii wide fullword
        $pos14 = "NtOpenProcess" ascii wide fullword
        $pos15 = "NtQueryAttributesFile" ascii wide fullword
        $pos16 = "NtQueryInformationFile" ascii wide fullword
        $pos17 = "NtQueryInformationJobObject" ascii wide fullword
        $pos18 = "NtQueryInstallUILanguage" ascii wide fullword
        $pos19 = "NtQueryKey" ascii wide fullword
        $pos20 = "NtQueryLicenseValue" ascii wide fullword
        $pos21 = "NtQuerySecurityAttributesToken" ascii wide fullword
        $pos22 = "NtQuerySecurityObject" ascii wide fullword
        $pos23 = "NtQueryVirtualMemory" ascii wide fullword
        $pos24 = "NtReleaseMutant" ascii wide fullword
        $pos25 = "NtSetInformationThread" ascii wide fullword
        $pos26 = "NtSetTimerEx" ascii wide fullword
        $pos27 = "NtTerminateProcess" ascii wide fullword
        $pos28 = "NtUnmapViewOfSection" ascii wide fullword
        $pos29 = "NtWaitForMultipleObjects" ascii wide fullword
        $pos30 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d4_0013 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateFile" ascii wide fullword
        $pos2 = "NtCreateSection" ascii wide fullword
        $pos3 = "NtDelayExecution" ascii wide fullword
        $pos4 = "NtDuplicateToken" ascii wide fullword
        $pos5 = "NtOpenMutant" ascii wide fullword
        $pos6 = "NtOpenProcess" ascii wide fullword
        $pos7 = "NtQueryInformationFile" ascii wide fullword
        $pos8 = "NtQueryInformationJobObject" ascii wide fullword
        $pos9 = "NtQuerySecurityObject" ascii wide fullword
        $pos10 = "NtQueryVirtualMemory" ascii wide fullword
        $pos11 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
        $neg1 = "NtWaitForMultipleObjects" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Delta_d4_0014 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "0.8214"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtAccessCheckByType" ascii wide fullword
        $pos2 = "NtAlpcAcceptConnectPort" ascii wide fullword
        $pos3 = "NtAlpcCreatePort" ascii wide fullword
        $pos4 = "NtAlpcSetInformation" ascii wide fullword
        $pos5 = "NtCreateFile" ascii wide fullword
        $pos6 = "NtCreateSection" ascii wide fullword
        $pos7 = "NtCreateTimer" ascii wide fullword
        $pos8 = "NtDeviceIoControlFile" ascii wide fullword
        $pos9 = "NtDuplicateToken" ascii wide fullword
        $pos10 = "NtEnumerateValueKey" ascii wide fullword
        $pos11 = "NtImpersonateAnonymousToken" ascii wide fullword
        $pos12 = "NtIsUILanguageComitted" ascii wide fullword
        $pos13 = "NtOpenMutant" ascii wide fullword
        $pos14 = "NtOpenProcess" ascii wide fullword
        $pos15 = "NtQueryAttributesFile" ascii wide fullword
        $pos16 = "NtQueryInformationFile" ascii wide fullword
        $pos17 = "NtQueryInformationJobObject" ascii wide fullword
        $pos18 = "NtQueryInstallUILanguage" ascii wide fullword
        $pos19 = "NtQueryKey" ascii wide fullword
        $pos20 = "NtQueryLicenseValue" ascii wide fullword
        $pos21 = "NtQuerySecurityAttributesToken" ascii wide fullword
        $pos22 = "NtQuerySecurityObject" ascii wide fullword
        $pos23 = "NtQueryVirtualMemory" ascii wide fullword
        $pos24 = "NtSetInformationThread" ascii wide fullword
        $pos25 = "NtSetTimerEx" ascii wide fullword
        $pos26 = "NtUnmapViewOfSection" ascii wide fullword
        $pos27 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $neg0 = "NtQueryDirectoryFile" ascii wide fullword
        $neg1 = "NtWaitForMultipleObjects" ascii wide fullword
    condition:
        23 of ($pos*) and not any of ($neg*)
}

rule APIARYM_kim_2018_Lambda_d4_0015 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "0.8000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtCreateProcessEx" ascii wide fullword
        $pos1 = "NtGetContextThread" ascii wide fullword
        $pos2 = "NtGetNextThread" ascii wide fullword
        $pos3 = "NtQuerySection" ascii wide fullword
        $pos4 = "NtQuerySemaphore" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d4_0016 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "0.8333"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCancelIoFile" ascii wide fullword
        $pos2 = "NtDelayExecution" ascii wide fullword
        $pos3 = "NtQuerySecurityObject" ascii wide fullword
        $pos4 = "NtQueryTimerResolution" ascii wide fullword
        $pos5 = "NtSetInformationToken" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_kim_2018_Lambda_d4_0017 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "1.0000"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtCreateNamedPipeFile" ascii wide fullword
        $pos1 = "NtDelayExecution" ascii wide fullword
        $pos2 = "NtOpenMutant" ascii wide fullword
        $pos3 = "NtOpenProcess" ascii wide fullword
        $pos4 = "NtQueryInformationFile" ascii wide fullword
        $pos5 = "NtQuerySecurityObject" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_kim_2018_Delta_d4_0018 {
    meta:
        source = "kim_2018"
        generated_utc = "2026-11-29T12:21:54Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 4
        k_ratio = "0.8750"
        config_hash = "aa737f3fe4a4"
    strings:
        $pos0 = "NtAccessCheck" ascii wide fullword
        $pos1 = "NtCreateFile" ascii wide fullword
        $pos2 = "NtCreateSection" ascii wide fullword
        $pos3 = "NtDuplicateToken" ascii wide fullword
        $pos4 = "NtQueryAttributesFile" ascii wide fullword
        $pos5 = "NtQueryInformationJobObject" ascii wide fullword
        $pos6 = "NtQueryVirtualMemory" ascii wide fullword
        $pos7 = "NtUnmapViewOfSection" ascii wide fullword
        $neg0 = "NtEnumerateValueKey" ascii wide fullword
    condition:
        7 of ($pos*) and not any of ($neg*)
}
