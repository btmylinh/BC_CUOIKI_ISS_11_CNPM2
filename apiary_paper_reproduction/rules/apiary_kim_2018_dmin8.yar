/*
 * APIARY Automatic YARA Rule Generator (Paper Algorithm 1 Reproduction)
 * Dataset: kim_2018 | d_MIN = 8
 * Raw Models: 85 | Synthesized Models: 56 (-34.12%)
 * Category Counts (Synthesized): Lambda=33, Delta=23, Gamma=0, Nu=0
 */


rule APIARY_kim_2018_Lambda_d8_0001 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtFlushInstructionCache" ascii wide fullword
        $api1 = "NtTraceEvent" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0002 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtCreateNamedPipeFile" ascii wide fullword
        $api1 = "NtDelayExecution" ascii wide fullword
        $api2 = "NtOpenKeyEx" ascii wide fullword
        $api3 = "NtOpenMutant" ascii wide fullword
        $api4 = "NtOpenProcess" ascii wide fullword
        $api5 = "NtQueryAttributesFile" ascii wide fullword
        $api6 = "NtQueryInformationFile" ascii wide fullword
        $api7 = "NtQuerySecurityObject" ascii wide fullword
        $api8 = "NtUnmapViewOfSection" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0003 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api1 = "NtCreateProcessEx" ascii wide fullword
        $api2 = "NtGetContextThread" ascii wide fullword
        $api3 = "NtGetNextThread" ascii wide fullword
        $api4 = "NtQueryEvent" ascii wide fullword
        $api5 = "NtQueryObject" ascii wide fullword
        $api6 = "NtQuerySection" ascii wide fullword
        $api7 = "NtQuerySemaphore" ascii wide fullword
        $api8 = "NtReadVirtualMemory" ascii wide fullword
        $api9 = "NtTraceEvent" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0004 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtConnectPort" ascii wide fullword
        $api1 = "NtCreateUserProcess" ascii wide fullword
        $api2 = "NtGetContextThread" ascii wide fullword
        $api3 = "NtOpenProcess" ascii wide fullword
        $api4 = "NtOpenThreadTokenEx" ascii wide fullword
        $api5 = "NtResumeProcess" ascii wide fullword
        $api6 = "NtResumeThread" ascii wide fullword
        $api7 = "NtSetContextThread" ascii wide fullword
        $api8 = "NtTerminateProcess" ascii wide fullword
        $api9 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api10 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0005 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAllocateLocallyUniqueId" ascii wide fullword
        $api2 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api3 = "NtFlushProcessWriteBuffers" ascii wide fullword
        $api4 = "NtFsControlFile" ascii wide fullword
        $api5 = "NtGetContextThread" ascii wide fullword
        $api6 = "NtGetNlsSectionPtr" ascii wide fullword
        $api7 = "NtGetWriteWatch" ascii wide fullword
        $api8 = "NtOpenThread" ascii wide fullword
        $api9 = "NtResetWriteWatch" ascii wide fullword
        $api10 = "NtSetContextThread" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0006 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtCreateSemaphore" ascii wide fullword
        $api2 = "NtDuplicateToken" ascii wide fullword
        $api3 = "NtOpenEvent" ascii wide fullword
        $api4 = "NtOpenKeyEx" ascii wide fullword
        $api5 = "NtOpenMutant" ascii wide fullword
        $api6 = "NtOpenProcess" ascii wide fullword
        $api7 = "NtQueryInformationFile" ascii wide fullword
        $api8 = "NtQueryInformationJobObject" ascii wide fullword
        $api9 = "NtReadVirtualMemory" ascii wide fullword
        $api10 = "NtSetInformationToken" ascii wide fullword
        $api11 = "NtUnmapViewOfSection" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0007 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api2 = "NtCreateProcessEx" ascii wide fullword
        $api3 = "NtGetContextThread" ascii wide fullword
        $api4 = "NtGetNextThread" ascii wide fullword
        $api5 = "NtOpenThread" ascii wide fullword
        $api6 = "NtQuerySection" ascii wide fullword
        $api7 = "NtQuerySemaphore" ascii wide fullword
        $api8 = "NtReadVirtualMemory" ascii wide fullword
        $api9 = "NtTraceEvent" ascii wide fullword
        $api10 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api11 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0008 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtDeleteValueKey" ascii wide fullword
        $api6 = "NtOpenProcess" ascii wide fullword
        $api7 = "NtOpenThread" ascii wide fullword
        $api8 = "NtQueryDefaultLocale" ascii wide fullword
        $api9 = "NtQueryEvent" ascii wide fullword
        $api10 = "NtReleaseWorkerFactoryWorker" ascii wide fullword
        $api11 = "NtSetValueKey" ascii wide fullword
        $api12 = "NtTraceEvent" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0009 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAllocateLocallyUniqueId" ascii wide fullword
        $api2 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtFlushProcessWriteBuffers" ascii wide fullword
        $api5 = "NtFsControlFile" ascii wide fullword
        $api6 = "NtGetContextThread" ascii wide fullword
        $api7 = "NtGetNlsSectionPtr" ascii wide fullword
        $api8 = "NtGetWriteWatch" ascii wide fullword
        $api9 = "NtLockFile" ascii wide fullword
        $api10 = "NtOpenThread" ascii wide fullword
        $api11 = "NtResetWriteWatch" ascii wide fullword
        $api12 = "NtWow64WriteVirtualMemory64" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0010 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAlpcConnectPort" ascii wide fullword
        $api2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api3 = "NtCreateUserProcess" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtOpenProcess" ascii wide fullword
        $api6 = "NtOpenThread" ascii wide fullword
        $api7 = "NtOpenThreadTokenEx" ascii wide fullword
        $api8 = "NtQuerySecurityObject" ascii wide fullword
        $api9 = "NtResumeThread" ascii wide fullword
        $api10 = "NtSetValueKey" ascii wide fullword
        $api11 = "NtTerminateProcess" ascii wide fullword
        $api12 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api13 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0011 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAllocateLocallyUniqueId" ascii wide fullword
        $api1 = "NtCreateUserProcess" ascii wide fullword
        $api2 = "NtDuplicateObject" ascii wide fullword
        $api3 = "NtLockFile" ascii wide fullword
        $api4 = "NtOpenProcess" ascii wide fullword
        $api5 = "NtOpenThreadTokenEx" ascii wide fullword
        $api6 = "NtQueryFullAttributesFile" ascii wide fullword
        $api7 = "NtQuerySecurityObject" ascii wide fullword
        $api8 = "NtReleaseWorkerFactoryWorker" ascii wide fullword
        $api9 = "NtResumeThread" ascii wide fullword
        $api10 = "NtTerminateProcess" ascii wide fullword
        $api11 = "NtUnlockFile" ascii wide fullword
        $api12 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api13 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0012 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtFlushInstructionCache" ascii wide fullword
        $api7 = "NtGetContextThread" ascii wide fullword
        $api8 = "NtOpenThreadTokenEx" ascii wide fullword
        $api9 = "NtReleaseSemaphore" ascii wide fullword
        $api10 = "NtResumeThread" ascii wide fullword
        $api11 = "NtSetContextThread" ascii wide fullword
        $api12 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api13 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0013 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtDeleteValueKey" ascii wide fullword
        $api6 = "NtMapCMFModule" ascii wide fullword
        $api7 = "NtNotifyChangeKey" ascii wide fullword
        $api8 = "NtOpenProcess" ascii wide fullword
        $api9 = "NtOpenThread" ascii wide fullword
        $api10 = "NtQueryDefaultLocale" ascii wide fullword
        $api11 = "NtQueryEvent" ascii wide fullword
        $api12 = "NtSetValueKey" ascii wide fullword
        $api13 = "NtTraceEvent" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0014 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtCreateUserProcess" ascii wide fullword
        $api1 = "NtDelayExecution" ascii wide fullword
        $api2 = "NtFsControlFile" ascii wide fullword
        $api3 = "NtGetContextThread" ascii wide fullword
        $api4 = "NtLockFile" ascii wide fullword
        $api5 = "NtNotifyChangeKey" ascii wide fullword
        $api6 = "NtQueryDefaultLocale" ascii wide fullword
        $api7 = "NtQuerySecurityObject" ascii wide fullword
        $api8 = "NtReadVirtualMemory" ascii wide fullword
        $api9 = "NtResumeThread" ascii wide fullword
        $api10 = "NtSetContextThread" ascii wide fullword
        $api11 = "NtWaitForMultipleObjects" ascii wide fullword
        $api12 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api13 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0015 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api2 = "NtCreateMutant" ascii wide fullword
        $api3 = "NtCreateUserProcess" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtFlushInstructionCache" ascii wide fullword
        $api6 = "NtMapCMFModule" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtQuerySecurityObject" ascii wide fullword
        $api9 = "NtReadVirtualMemory" ascii wide fullword
        $api10 = "NtSetValueKey" ascii wide fullword
        $api11 = "NtTerminateProcess" ascii wide fullword
        $api12 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api13 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0016 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcQueryInformation" ascii wide fullword
        $api2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api3 = "NtCancelIoFile" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtQueryDefaultLocale" ascii wide fullword
        $api7 = "NtQueryEvent" ascii wide fullword
        $api8 = "NtQueryTimerResolution" ascii wide fullword
        $api9 = "NtResumeThread" ascii wide fullword
        $api10 = "NtSetValueKey" ascii wide fullword
        $api11 = "NtTerminateThread" ascii wide fullword
        $api12 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api13 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0017 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api3 = "NtCreateUserProcess" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtFlushInstructionCache" ascii wide fullword
        $api6 = "NtFsControlFile" ascii wide fullword
        $api7 = "NtGetContextThread" ascii wide fullword
        $api8 = "NtOpenThread" ascii wide fullword
        $api9 = "NtQueryDefaultLocale" ascii wide fullword
        $api10 = "NtSetContextThread" ascii wide fullword
        $api11 = "NtTerminateThread" ascii wide fullword
        $api12 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api13 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0018 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcQueryInformation" ascii wide fullword
        $api2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api3 = "NtCreateNamedPipeFile" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtOpenProcess" ascii wide fullword
        $api7 = "NtOpenThread" ascii wide fullword
        $api8 = "NtQueryEvent" ascii wide fullword
        $api9 = "NtQuerySecurityObject" ascii wide fullword
        $api10 = "NtQueryTimerResolution" ascii wide fullword
        $api11 = "NtResumeThread" ascii wide fullword
        $api12 = "NtSetValueKey" ascii wide fullword
        $api13 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api14 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0019 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAllocateLocallyUniqueId" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtConnectPort" ascii wide fullword
        $api5 = "NtCreateMutant" ascii wide fullword
        $api6 = "NtCreateSemaphore" ascii wide fullword
        $api7 = "NtDuplicateObject" ascii wide fullword
        $api8 = "NtDuplicateToken" ascii wide fullword
        $api9 = "NtOpenEvent" ascii wide fullword
        $api10 = "NtQueryDefaultLocale" ascii wide fullword
        $api11 = "NtQueryInformationJobObject" ascii wide fullword
        $api12 = "NtQuerySecurityObject" ascii wide fullword
        $api13 = "NtRequestWaitReplyPort" ascii wide fullword
        $api14 = "NtUnmapViewOfSection" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0020 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAlpcConnectPort" ascii wide fullword
        $api2 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api3 = "NtAlpcQueryInformation" ascii wide fullword
        $api4 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api5 = "NtCreateUserProcess" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtOpenThread" ascii wide fullword
        $api9 = "NtQueryEvent" ascii wide fullword
        $api10 = "NtReadVirtualMemory" ascii wide fullword
        $api11 = "NtResumeThread" ascii wide fullword
        $api12 = "NtTraceEvent" ascii wide fullword
        $api13 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api14 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0021 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAlpcQueryInformation" ascii wide fullword
        $api2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api3 = "NtCreateSemaphore" ascii wide fullword
        $api4 = "NtDuplicateObject" ascii wide fullword
        $api5 = "NtDuplicateToken" ascii wide fullword
        $api6 = "NtNotifyChangeKey" ascii wide fullword
        $api7 = "NtOpenEvent" ascii wide fullword
        $api8 = "NtOpenMutant" ascii wide fullword
        $api9 = "NtOpenProcess" ascii wide fullword
        $api10 = "NtQueryEvent" ascii wide fullword
        $api11 = "NtQueryInformationFile" ascii wide fullword
        $api12 = "NtQueryInformationJobObject" ascii wide fullword
        $api13 = "NtQuerySecurityObject" ascii wide fullword
        $api14 = "NtSetInformationToken" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0022 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAlpcConnectPort" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtFindAtom" ascii wide fullword
        $api7 = "NtFlushInstructionCache" ascii wide fullword
        $api8 = "NtFsControlFile" ascii wide fullword
        $api9 = "NtGetContextThread" ascii wide fullword
        $api10 = "NtQueryEvent" ascii wide fullword
        $api11 = "NtReadVirtualMemory" ascii wide fullword
        $api12 = "NtSetContextThread" ascii wide fullword
        $api13 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api14 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0023 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAlpcQueryInformation" ascii wide fullword
        $api2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api3 = "NtCancelIoFile" ascii wide fullword
        $api4 = "NtCreateFile" ascii wide fullword
        $api5 = "NtCreateMutant" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtDuplicateObject" ascii wide fullword
        $api8 = "NtDuplicateToken" ascii wide fullword
        $api9 = "NtMapCMFModule" ascii wide fullword
        $api10 = "NtNotifyChangeKey" ascii wide fullword
        $api11 = "NtQueryTimerResolution" ascii wide fullword
        $api12 = "NtSetInformationToken" ascii wide fullword
        $api13 = "NtSetValueKey" ascii wide fullword
        $api14 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $api15 = "NtWorkerFactoryWorkerReady" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0024 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtDeleteValueKey" ascii wide fullword
        $api7 = "NtGetContextThread" ascii wide fullword
        $api8 = "NtOpenThread" ascii wide fullword
        $api9 = "NtQueryEvent" ascii wide fullword
        $api10 = "NtResumeProcess" ascii wide fullword
        $api11 = "NtResumeThread" ascii wide fullword
        $api12 = "NtSetContextThread" ascii wide fullword
        $api13 = "NtTraceEvent" ascii wide fullword
        $api14 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api15 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0025 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtCreateNamedPipeFile" ascii wide fullword
        $api5 = "NtCreateUserProcess" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtOpenThread" ascii wide fullword
        $api9 = "NtOpenThreadTokenEx" ascii wide fullword
        $api10 = "NtQuerySecurityObject" ascii wide fullword
        $api11 = "NtQueryTimerResolution" ascii wide fullword
        $api12 = "NtResumeThread" ascii wide fullword
        $api13 = "NtTerminateProcess" ascii wide fullword
        $api14 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api15 = "NtWriteFile" ascii wide fullword
        $api16 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0026 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAlpcConnectPort" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtDuplicateObject" ascii wide fullword
        $api6 = "NtNotifyChangeKey" ascii wide fullword
        $api7 = "NtOpenMutant" ascii wide fullword
        $api8 = "NtOpenProcess" ascii wide fullword
        $api9 = "NtOpenThread" ascii wide fullword
        $api10 = "NtQueryDirectoryFile" ascii wide fullword
        $api11 = "NtQueryInformationFile" ascii wide fullword
        $api12 = "NtQuerySecurityObject" ascii wide fullword
        $api13 = "NtResumeThread" ascii wide fullword
        $api14 = "NtTerminateProcess" ascii wide fullword
        $api15 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api16 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0027 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtConnectPort" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtDeleteAtom" ascii wide fullword
        $api7 = "NtDuplicateObject" ascii wide fullword
        $api8 = "NtNotifyChangeKey" ascii wide fullword
        $api9 = "NtOpenMutant" ascii wide fullword
        $api10 = "NtOpenProcess" ascii wide fullword
        $api11 = "NtOpenThreadTokenEx" ascii wide fullword
        $api12 = "NtQueryDefaultLocale" ascii wide fullword
        $api13 = "NtQueryInformationFile" ascii wide fullword
        $api14 = "NtRequestWaitReplyPort" ascii wide fullword
        $api15 = "NtSetInformationThread" ascii wide fullword
        $api16 = "NtTerminateThread" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0028 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAccessCheckByType" ascii wide fullword
        $api1 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api2 = "NtAlpcAcceptConnectPort" ascii wide fullword
        $api3 = "NtAlpcConnectPort" ascii wide fullword
        $api4 = "NtAlpcQueryInformation" ascii wide fullword
        $api5 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api6 = "NtAlpcSetInformation" ascii wide fullword
        $api7 = "NtCreateUserProcess" ascii wide fullword
        $api8 = "NtDelayExecution" ascii wide fullword
        $api9 = "NtOpenProcess" ascii wide fullword
        $api10 = "NtOpenThread" ascii wide fullword
        $api11 = "NtQueryDefaultLocale" ascii wide fullword
        $api12 = "NtQueryEvent" ascii wide fullword
        $api13 = "NtResumeThread" ascii wide fullword
        $api14 = "NtSetValueKey" ascii wide fullword
        $api15 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api16 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0029 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAlpcConnectPort" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtMapCMFModule" ascii wide fullword
        $api6 = "NtOpenMutant" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtOpenThread" ascii wide fullword
        $api9 = "NtQueryDirectoryFile" ascii wide fullword
        $api10 = "NtQueryInformationFile" ascii wide fullword
        $api11 = "NtQuerySecurityObject" ascii wide fullword
        $api12 = "NtResumeThread" ascii wide fullword
        $api13 = "NtTerminateProcess" ascii wide fullword
        $api14 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $api15 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api16 = "NtWriteFile" ascii wide fullword
        $api17 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0030 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcQueryInformation" ascii wide fullword
        $api2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api3 = "NtCreateNamedPipeFile" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtMapCMFModule" ascii wide fullword
        $api7 = "NtNotifyChangeKey" ascii wide fullword
        $api8 = "NtOpenProcess" ascii wide fullword
        $api9 = "NtOpenThread" ascii wide fullword
        $api10 = "NtOpenThreadTokenEx" ascii wide fullword
        $api11 = "NtQuerySecurityObject" ascii wide fullword
        $api12 = "NtQueryTimerResolution" ascii wide fullword
        $api13 = "NtResumeThread" ascii wide fullword
        $api14 = "NtTerminateProcess" ascii wide fullword
        $api15 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api16 = "NtWriteFile" ascii wide fullword
        $api17 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0031 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtConnectPort" ascii wide fullword
        $api2 = "NtCreateFile" ascii wide fullword
        $api3 = "NtCreateSemaphore" ascii wide fullword
        $api4 = "NtCreateUserProcess" ascii wide fullword
        $api5 = "NtDuplicateObject" ascii wide fullword
        $api6 = "NtDuplicateToken" ascii wide fullword
        $api7 = "NtGetContextThread" ascii wide fullword
        $api8 = "NtOpenEvent" ascii wide fullword
        $api9 = "NtOpenMutant" ascii wide fullword
        $api10 = "NtOpenProcess" ascii wide fullword
        $api11 = "NtQueryInformationFile" ascii wide fullword
        $api12 = "NtRequestWaitReplyPort" ascii wide fullword
        $api13 = "NtSetInformationThread" ascii wide fullword
        $api14 = "NtTerminateProcess" ascii wide fullword
        $api15 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $api16 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api17 = "NtWriteVirtualMemory" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0032 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api1 = "NtAllocateLocallyUniqueId" ascii wide fullword
        $api2 = "NtAlpcConnectPort" ascii wide fullword
        $api3 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api4 = "NtAlpcQueryInformation" ascii wide fullword
        $api5 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api6 = "NtCreateMutant" ascii wide fullword
        $api7 = "NtDelayExecution" ascii wide fullword
        $api8 = "NtMapCMFModule" ascii wide fullword
        $api9 = "NtNotifyChangeKey" ascii wide fullword
        $api10 = "NtOpenProcess" ascii wide fullword
        $api11 = "NtOpenThreadTokenEx" ascii wide fullword
        $api12 = "NtQueryDefaultLocale" ascii wide fullword
        $api13 = "NtQueryEvent" ascii wide fullword
        $api14 = "NtQueryInformationFile" ascii wide fullword
        $api15 = "NtQueryTimerResolution" ascii wide fullword
        $api16 = "NtReleaseMutant" ascii wide fullword
        $api17 = "NtSetValueKey" ascii wide fullword
        $api18 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Lambda_d8_0033 {
    meta:
        dataset = "kim_2018"
        category = "Lambda"
        d_min = 8
    strings:
        $api0 = "NtAccessCheckByType" ascii wide fullword
        $api1 = "NtAlpcAcceptConnectPort" ascii wide fullword
        $api2 = "NtAlpcConnectPort" ascii wide fullword
        $api3 = "NtAlpcCreatePort" ascii wide fullword
        $api4 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api5 = "NtAlpcQueryInformation" ascii wide fullword
        $api6 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api7 = "NtCreateMutant" ascii wide fullword
        $api8 = "NtCreateTimer" ascii wide fullword
        $api9 = "NtDelayExecution" ascii wide fullword
        $api10 = "NtDeleteValueKey" ascii wide fullword
        $api11 = "NtImpersonateAnonymousToken" ascii wide fullword
        $api12 = "NtOpenProcess" ascii wide fullword
        $api13 = "NtOpenThread" ascii wide fullword
        $api14 = "NtOpenThreadTokenEx" ascii wide fullword
        $api15 = "NtQueryDefaultLocale" ascii wide fullword
        $api16 = "NtQueryEvent" ascii wide fullword
        $api17 = "NtSetTimerEx" ascii wide fullword
        $api18 = "NtSetValueKey" ascii wide fullword
        $api19 = "NtTerminateThread" ascii wide fullword
        $api20 = "NtTraceEvent" ascii wide fullword
    condition:
        all of them
}

rule APIARY_kim_2018_Delta_d8_0034 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtCreateFile" ascii wide fullword
        $api1 = "NtCreateSemaphore" ascii wide fullword
        $api2 = "NtOpenMutant" ascii wide fullword
        $api3 = "NtOpenProcess" ascii wide fullword
        $api4 = "NtOpenProcessToken" ascii wide fullword
        $api5 = "NtQueryAttributesFile" ascii wide fullword
        $api6 = "NtQueryInformationFile" ascii wide fullword
        $api7 = "NtQuerySecurityObject" ascii wide fullword
        $api8 = "NtUnmapViewOfSection" ascii wide fullword
        $api9 = "NtOpenKeyEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and (not $api9)
}

rule APIARY_kim_2018_Delta_d8_0035 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtCreateFile" ascii wide fullword
        $api1 = "NtDelayExecution" ascii wide fullword
        $api2 = "NtOpenMutant" ascii wide fullword
        $api3 = "NtOpenProcess" ascii wide fullword
        $api4 = "NtOpenProcessToken" ascii wide fullword
        $api5 = "NtQueryAttributesFile" ascii wide fullword
        $api6 = "NtQueryInformationFile" ascii wide fullword
        $api7 = "NtQuerySecurityObject" ascii wide fullword
        $api8 = "NtUnmapViewOfSection" ascii wide fullword
        $api9 = "NtOpenKeyEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and (not $api9)
}

rule APIARY_kim_2018_Delta_d8_0036 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtCreateFile" ascii wide fullword
        $api1 = "NtCreateSemaphore" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtOpenKeyEx" ascii wide fullword
        $api4 = "NtOpenMutant" ascii wide fullword
        $api5 = "NtOpenProcess" ascii wide fullword
        $api6 = "NtOpenProcessToken" ascii wide fullword
        $api7 = "NtQueryAttributesFile" ascii wide fullword
        $api8 = "NtQueryDefaultLocale" ascii wide fullword
        $api9 = "NtQueryInformationFile" ascii wide fullword
        $api10 = "NtQuerySecurityObject" ascii wide fullword
        $api11 = "NtSetValueKey" ascii wide fullword
        $api12 = "NtUnmapViewOfSection" ascii wide fullword
        $api13 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and (not $api13)
}

rule APIARY_kim_2018_Delta_d8_0037 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtCreateFile" ascii wide fullword
        $api2 = "NtCreateSemaphore" ascii wide fullword
        $api3 = "NtDuplicateToken" ascii wide fullword
        $api4 = "NtOpenKeyEx" ascii wide fullword
        $api5 = "NtOpenMutant" ascii wide fullword
        $api6 = "NtOpenProcess" ascii wide fullword
        $api7 = "NtOpenProcessToken" ascii wide fullword
        $api8 = "NtQueryAttributesFile" ascii wide fullword
        $api9 = "NtQueryInformationFile" ascii wide fullword
        $api10 = "NtQueryInformationJobObject" ascii wide fullword
        $api11 = "NtQuerySecurityObject" ascii wide fullword
        $api12 = "NtUnmapViewOfSection" ascii wide fullword
        $api13 = "NtOpenEvent" ascii wide fullword
        $api14 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and (not $api13) and (not $api14)
}

rule APIARY_kim_2018_Delta_d8_0038 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtCreateFile" ascii wide fullword
        $api2 = "NtCreateSemaphore" ascii wide fullword
        $api3 = "NtDuplicateToken" ascii wide fullword
        $api4 = "NtOpenKeyEx" ascii wide fullword
        $api5 = "NtOpenMutant" ascii wide fullword
        $api6 = "NtOpenProcess" ascii wide fullword
        $api7 = "NtOpenProcessToken" ascii wide fullword
        $api8 = "NtQueryAttributesFile" ascii wide fullword
        $api9 = "NtQueryDefaultLocale" ascii wide fullword
        $api10 = "NtQueryInformationFile" ascii wide fullword
        $api11 = "NtQueryInformationJobObject" ascii wide fullword
        $api12 = "NtQuerySecurityObject" ascii wide fullword
        $api13 = "NtUnmapViewOfSection" ascii wide fullword
        $api14 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and (not $api14)
}

rule APIARY_kim_2018_Delta_d8_0039 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtCreateFile" ascii wide fullword
        $api2 = "NtCreateSemaphore" ascii wide fullword
        $api3 = "NtDuplicateToken" ascii wide fullword
        $api4 = "NtOpenEvent" ascii wide fullword
        $api5 = "NtOpenKeyEx" ascii wide fullword
        $api6 = "NtOpenMutant" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtOpenProcessToken" ascii wide fullword
        $api9 = "NtQueryAttributesFile" ascii wide fullword
        $api10 = "NtQueryInformationFile" ascii wide fullword
        $api11 = "NtQueryInformationJobObject" ascii wide fullword
        $api12 = "NtQuerySecurityObject" ascii wide fullword
        $api13 = "NtUnmapViewOfSection" ascii wide fullword
        $api14 = "NtQueryDirectoryFile" ascii wide fullword
        $api15 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and (not $api14) and (not $api15)
}

rule APIARY_kim_2018_Delta_d8_0040 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtCreateFile" ascii wide fullword
        $api2 = "NtCreateSemaphore" ascii wide fullword
        $api3 = "NtDuplicateToken" ascii wide fullword
        $api4 = "NtOpenEvent" ascii wide fullword
        $api5 = "NtOpenKeyEx" ascii wide fullword
        $api6 = "NtOpenMutant" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtOpenProcessToken" ascii wide fullword
        $api9 = "NtQueryAttributesFile" ascii wide fullword
        $api10 = "NtQueryInformationFile" ascii wide fullword
        $api11 = "NtQueryInformationJobObject" ascii wide fullword
        $api12 = "NtQuerySecurityObject" ascii wide fullword
        $api13 = "NtQueryTimerResolution" ascii wide fullword
        $api14 = "NtUnmapViewOfSection" ascii wide fullword
        $api15 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and (not $api15)
}

rule APIARY_kim_2018_Delta_d8_0041 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api2 = "NtCreateFile" ascii wide fullword
        $api3 = "NtCreateMutant" ascii wide fullword
        $api4 = "NtCreateSemaphore" ascii wide fullword
        $api5 = "NtDuplicateToken" ascii wide fullword
        $api6 = "NtOpenKeyEx" ascii wide fullword
        $api7 = "NtOpenMutant" ascii wide fullword
        $api8 = "NtOpenProcess" ascii wide fullword
        $api9 = "NtOpenProcessToken" ascii wide fullword
        $api10 = "NtQueryAttributesFile" ascii wide fullword
        $api11 = "NtQueryInformationFile" ascii wide fullword
        $api12 = "NtQueryInformationJobObject" ascii wide fullword
        $api13 = "NtQuerySecurityObject" ascii wide fullword
        $api14 = "NtUnmapViewOfSection" ascii wide fullword
        $api15 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and (not $api15)
}

rule APIARY_kim_2018_Delta_d8_0042 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtConnectPort" ascii wide fullword
        $api2 = "NtCreateFile" ascii wide fullword
        $api3 = "NtCreateSemaphore" ascii wide fullword
        $api4 = "NtDuplicateToken" ascii wide fullword
        $api5 = "NtMapCMFModule" ascii wide fullword
        $api6 = "NtOpenEvent" ascii wide fullword
        $api7 = "NtOpenKeyEx" ascii wide fullword
        $api8 = "NtOpenProcessToken" ascii wide fullword
        $api9 = "NtOpenThreadTokenEx" ascii wide fullword
        $api10 = "NtQueryAttributesFile" ascii wide fullword
        $api11 = "NtQueryInformationJobObject" ascii wide fullword
        $api12 = "NtQueryTimerResolution" ascii wide fullword
        $api13 = "NtRequestWaitReplyPort" ascii wide fullword
        $api14 = "NtResumeThread" ascii wide fullword
        $api15 = "NtUnmapViewOfSection" ascii wide fullword
        $api16 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and (not $api16)
}

rule APIARY_kim_2018_Delta_d8_0043 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtCreateFile" ascii wide fullword
        $api2 = "NtCreateSemaphore" ascii wide fullword
        $api3 = "NtDuplicateToken" ascii wide fullword
        $api4 = "NtMapCMFModule" ascii wide fullword
        $api5 = "NtNotifyChangeKey" ascii wide fullword
        $api6 = "NtOpenEvent" ascii wide fullword
        $api7 = "NtOpenKeyEx" ascii wide fullword
        $api8 = "NtOpenMutant" ascii wide fullword
        $api9 = "NtOpenProcess" ascii wide fullword
        $api10 = "NtOpenProcessToken" ascii wide fullword
        $api11 = "NtQueryAttributesFile" ascii wide fullword
        $api12 = "NtQueryInformationFile" ascii wide fullword
        $api13 = "NtQueryInformationJobObject" ascii wide fullword
        $api14 = "NtQuerySecurityObject" ascii wide fullword
        $api15 = "NtUnmapViewOfSection" ascii wide fullword
        $api16 = "NtWriteFile" ascii wide fullword
        $api17 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and (not $api17)
}

rule APIARY_kim_2018_Delta_d8_0044 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtCreateFile" ascii wide fullword
        $api2 = "NtCreateUserProcess" ascii wide fullword
        $api3 = "NtDuplicateToken" ascii wide fullword
        $api4 = "NtOpenKeyEx" ascii wide fullword
        $api5 = "NtOpenMutant" ascii wide fullword
        $api6 = "NtOpenProcess" ascii wide fullword
        $api7 = "NtOpenProcessToken" ascii wide fullword
        $api8 = "NtQueryAttributesFile" ascii wide fullword
        $api9 = "NtQueryDefaultLocale" ascii wide fullword
        $api10 = "NtQueryInformationFile" ascii wide fullword
        $api11 = "NtQueryInformationJobObject" ascii wide fullword
        $api12 = "NtQuerySecurityObject" ascii wide fullword
        $api13 = "NtSetInformationThread" ascii wide fullword
        $api14 = "NtTerminateProcess" ascii wide fullword
        $api15 = "NtUnmapViewOfSection" ascii wide fullword
        $api16 = "NtWriteFile" ascii wide fullword
        $api17 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and (not $api17)
}

rule APIARY_kim_2018_Delta_d8_0045 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtCreateFile" ascii wide fullword
        $api2 = "NtCreateSemaphore" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtDuplicateToken" ascii wide fullword
        $api5 = "NtOpenKeyEx" ascii wide fullword
        $api6 = "NtOpenMutant" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtOpenProcessToken" ascii wide fullword
        $api9 = "NtQueryAttributesFile" ascii wide fullword
        $api10 = "NtQueryInformationFile" ascii wide fullword
        $api11 = "NtQueryInformationJobObject" ascii wide fullword
        $api12 = "NtQuerySecurityObject" ascii wide fullword
        $api13 = "NtQueryTimerResolution" ascii wide fullword
        $api14 = "NtSetInformationThread" ascii wide fullword
        $api15 = "NtTerminateProcess" ascii wide fullword
        $api16 = "NtUnmapViewOfSection" ascii wide fullword
        $api17 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and (not $api17)
}

rule APIARY_kim_2018_Delta_d8_0046 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAlpcConnectPort" ascii wide fullword
        $api1 = "NtAlpcQueryInformation" ascii wide fullword
        $api2 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api3 = "NtCreateFile" ascii wide fullword
        $api4 = "NtCreateSemaphore" ascii wide fullword
        $api5 = "NtDuplicateObject" ascii wide fullword
        $api6 = "NtOpenEvent" ascii wide fullword
        $api7 = "NtOpenKeyEx" ascii wide fullword
        $api8 = "NtOpenMutant" ascii wide fullword
        $api9 = "NtOpenProcess" ascii wide fullword
        $api10 = "NtOpenProcessToken" ascii wide fullword
        $api11 = "NtQueryAttributesFile" ascii wide fullword
        $api12 = "NtQueryDefaultLocale" ascii wide fullword
        $api13 = "NtQueryInformationFile" ascii wide fullword
        $api14 = "NtQuerySecurityObject" ascii wide fullword
        $api15 = "NtTerminateProcess" ascii wide fullword
        $api16 = "NtUnmapViewOfSection" ascii wide fullword
        $api17 = "NtWriteFile" ascii wide fullword
        $api18 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and (not $api18)
}

rule APIARY_kim_2018_Delta_d8_0047 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtConnectPort" ascii wide fullword
        $api2 = "NtCreateFile" ascii wide fullword
        $api3 = "NtCreateMutant" ascii wide fullword
        $api4 = "NtCreateSemaphore" ascii wide fullword
        $api5 = "NtDuplicateToken" ascii wide fullword
        $api6 = "NtOpenEvent" ascii wide fullword
        $api7 = "NtOpenKeyEx" ascii wide fullword
        $api8 = "NtOpenMutant" ascii wide fullword
        $api9 = "NtOpenProcessToken" ascii wide fullword
        $api10 = "NtOpenThreadTokenEx" ascii wide fullword
        $api11 = "NtQueryAttributesFile" ascii wide fullword
        $api12 = "NtQueryDefaultLocale" ascii wide fullword
        $api13 = "NtQueryInformationJobObject" ascii wide fullword
        $api14 = "NtReleaseMutant" ascii wide fullword
        $api15 = "NtRequestWaitReplyPort" ascii wide fullword
        $api16 = "NtUnmapViewOfSection" ascii wide fullword
        $api17 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $api18 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and (not $api18)
}

rule APIARY_kim_2018_Delta_d8_0048 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtConnectPort" ascii wide fullword
        $api2 = "NtCreateFile" ascii wide fullword
        $api3 = "NtCreateSemaphore" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtDuplicateToken" ascii wide fullword
        $api6 = "NtMapCMFModule" ascii wide fullword
        $api7 = "NtOpenEvent" ascii wide fullword
        $api8 = "NtOpenKeyEx" ascii wide fullword
        $api9 = "NtOpenMutant" ascii wide fullword
        $api10 = "NtOpenProcess" ascii wide fullword
        $api11 = "NtOpenProcessToken" ascii wide fullword
        $api12 = "NtOpenThreadTokenEx" ascii wide fullword
        $api13 = "NtQueryAttributesFile" ascii wide fullword
        $api14 = "NtQueryInformationFile" ascii wide fullword
        $api15 = "NtQueryInformationJobObject" ascii wide fullword
        $api16 = "NtQuerySecurityObject" ascii wide fullword
        $api17 = "NtRequestWaitReplyPort" ascii wide fullword
        $api18 = "NtUnmapViewOfSection" ascii wide fullword
        $api19 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and (not $api19)
}

rule APIARY_kim_2018_Delta_d8_0049 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAlpcConnectPort" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtCreateFile" ascii wide fullword
        $api5 = "NtCreateSemaphore" ascii wide fullword
        $api6 = "NtDuplicateObject" ascii wide fullword
        $api7 = "NtDuplicateToken" ascii wide fullword
        $api8 = "NtOpenEvent" ascii wide fullword
        $api9 = "NtOpenKeyEx" ascii wide fullword
        $api10 = "NtOpenMutant" ascii wide fullword
        $api11 = "NtOpenProcess" ascii wide fullword
        $api12 = "NtOpenProcessToken" ascii wide fullword
        $api13 = "NtQueryAttributesFile" ascii wide fullword
        $api14 = "NtQueryInformationFile" ascii wide fullword
        $api15 = "NtQueryInformationJobObject" ascii wide fullword
        $api16 = "NtQuerySecurityObject" ascii wide fullword
        $api17 = "NtSetInformationThread" ascii wide fullword
        $api18 = "NtTerminateProcess" ascii wide fullword
        $api19 = "NtUnmapViewOfSection" ascii wide fullword
        $api20 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and (not $api20)
}

rule APIARY_kim_2018_Delta_d8_0050 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtConnectPort" ascii wide fullword
        $api2 = "NtCreateFile" ascii wide fullword
        $api3 = "NtCreateSemaphore" ascii wide fullword
        $api4 = "NtDuplicateToken" ascii wide fullword
        $api5 = "NtOpenEvent" ascii wide fullword
        $api6 = "NtOpenKeyEx" ascii wide fullword
        $api7 = "NtOpenMutant" ascii wide fullword
        $api8 = "NtOpenProcess" ascii wide fullword
        $api9 = "NtOpenProcessToken" ascii wide fullword
        $api10 = "NtOpenThreadTokenEx" ascii wide fullword
        $api11 = "NtQueryAttributesFile" ascii wide fullword
        $api12 = "NtQueryInformationFile" ascii wide fullword
        $api13 = "NtQueryInformationJobObject" ascii wide fullword
        $api14 = "NtQuerySecurityObject" ascii wide fullword
        $api15 = "NtRequestWaitReplyPort" ascii wide fullword
        $api16 = "NtResumeThread" ascii wide fullword
        $api17 = "NtSetInformationThread" ascii wide fullword
        $api18 = "NtTerminateProcess" ascii wide fullword
        $api19 = "NtUnmapViewOfSection" ascii wide fullword
        $api20 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and (not $api20)
}

rule APIARY_kim_2018_Delta_d8_0051 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAlpcConnectPort" ascii wide fullword
        $api2 = "NtAlpcQueryInformation" ascii wide fullword
        $api3 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api4 = "NtCreateFile" ascii wide fullword
        $api5 = "NtCreateSemaphore" ascii wide fullword
        $api6 = "NtDuplicateObject" ascii wide fullword
        $api7 = "NtDuplicateToken" ascii wide fullword
        $api8 = "NtFsControlFile" ascii wide fullword
        $api9 = "NtNotifyChangeKey" ascii wide fullword
        $api10 = "NtOpenEvent" ascii wide fullword
        $api11 = "NtOpenKeyEx" ascii wide fullword
        $api12 = "NtOpenMutant" ascii wide fullword
        $api13 = "NtOpenProcess" ascii wide fullword
        $api14 = "NtOpenProcessToken" ascii wide fullword
        $api15 = "NtQueryAttributesFile" ascii wide fullword
        $api16 = "NtQueryInformationFile" ascii wide fullword
        $api17 = "NtQueryInformationJobObject" ascii wide fullword
        $api18 = "NtQuerySecurityObject" ascii wide fullword
        $api19 = "NtSetInformationThread" ascii wide fullword
        $api20 = "NtTerminateProcess" ascii wide fullword
        $api21 = "NtUnmapViewOfSection" ascii wide fullword
        $api22 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and (not $api22)
}

rule APIARY_kim_2018_Delta_d8_0052 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtConnectPort" ascii wide fullword
        $api2 = "NtCreateFile" ascii wide fullword
        $api3 = "NtCreateMutant" ascii wide fullword
        $api4 = "NtCreateSemaphore" ascii wide fullword
        $api5 = "NtDuplicateToken" ascii wide fullword
        $api6 = "NtMapCMFModule" ascii wide fullword
        $api7 = "NtOpenEvent" ascii wide fullword
        $api8 = "NtOpenKeyEx" ascii wide fullword
        $api9 = "NtOpenMutant" ascii wide fullword
        $api10 = "NtOpenProcess" ascii wide fullword
        $api11 = "NtOpenProcessToken" ascii wide fullword
        $api12 = "NtOpenThreadTokenEx" ascii wide fullword
        $api13 = "NtQueryAttributesFile" ascii wide fullword
        $api14 = "NtQueryInformationFile" ascii wide fullword
        $api15 = "NtQueryInformationJobObject" ascii wide fullword
        $api16 = "NtQueryKey" ascii wide fullword
        $api17 = "NtQuerySecurityObject" ascii wide fullword
        $api18 = "NtQueryTimerResolution" ascii wide fullword
        $api19 = "NtReleaseMutant" ascii wide fullword
        $api20 = "NtRequestWaitReplyPort" ascii wide fullword
        $api21 = "NtSetInformationThread" ascii wide fullword
        $api22 = "NtTerminateProcess" ascii wide fullword
        $api23 = "NtUnmapViewOfSection" ascii wide fullword
        $api24 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $api25 = "NtFindAtom" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and (not $api25)
}

rule APIARY_kim_2018_Delta_d8_0053 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtConnectPort" ascii wide fullword
        $api2 = "NtCreateFile" ascii wide fullword
        $api3 = "NtCreateMutant" ascii wide fullword
        $api4 = "NtCreateSemaphore" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtDeleteAtom" ascii wide fullword
        $api7 = "NtDuplicateToken" ascii wide fullword
        $api8 = "NtFindAtom" ascii wide fullword
        $api9 = "NtMapCMFModule" ascii wide fullword
        $api10 = "NtOpenEvent" ascii wide fullword
        $api11 = "NtOpenKeyEx" ascii wide fullword
        $api12 = "NtOpenMutant" ascii wide fullword
        $api13 = "NtOpenProcessToken" ascii wide fullword
        $api14 = "NtOpenThreadTokenEx" ascii wide fullword
        $api15 = "NtQueryAttributesFile" ascii wide fullword
        $api16 = "NtQueryInformationFile" ascii wide fullword
        $api17 = "NtQueryInformationJobObject" ascii wide fullword
        $api18 = "NtQueryKey" ascii wide fullword
        $api19 = "NtQueryTimerResolution" ascii wide fullword
        $api20 = "NtReleaseMutant" ascii wide fullword
        $api21 = "NtRequestWaitReplyPort" ascii wide fullword
        $api22 = "NtSetInformationThread" ascii wide fullword
        $api23 = "NtTerminateProcess" ascii wide fullword
        $api24 = "NtUnmapViewOfSection" ascii wide fullword
        $api25 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $api26 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and (not $api26)
}

rule APIARY_kim_2018_Delta_d8_0054 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAdjustPrivilegesToken" ascii wide fullword
        $api2 = "NtAlpcConnectPort" ascii wide fullword
        $api3 = "NtAlpcQueryInformation" ascii wide fullword
        $api4 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api5 = "NtCreateFile" ascii wide fullword
        $api6 = "NtCreateSemaphore" ascii wide fullword
        $api7 = "NtCreateUserProcess" ascii wide fullword
        $api8 = "NtDuplicateObject" ascii wide fullword
        $api9 = "NtDuplicateToken" ascii wide fullword
        $api10 = "NtOpenEvent" ascii wide fullword
        $api11 = "NtOpenKeyEx" ascii wide fullword
        $api12 = "NtOpenMutant" ascii wide fullword
        $api13 = "NtOpenProcess" ascii wide fullword
        $api14 = "NtOpenProcessToken" ascii wide fullword
        $api15 = "NtQueryAttributesFile" ascii wide fullword
        $api16 = "NtQueryInformationFile" ascii wide fullword
        $api17 = "NtQueryInformationJobObject" ascii wide fullword
        $api18 = "NtQueryKey" ascii wide fullword
        $api19 = "NtQuerySecurityObject" ascii wide fullword
        $api20 = "NtResumeThread" ascii wide fullword
        $api21 = "NtSetInformationThread" ascii wide fullword
        $api22 = "NtTerminateProcess" ascii wide fullword
        $api23 = "NtUnmapViewOfSection" ascii wide fullword
        $api24 = "NtWow64WriteVirtualMemory64" ascii wide fullword
        $api25 = "NtWriteVirtualMemory" ascii wide fullword
        $api26 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and (not $api26)
}

rule APIARY_kim_2018_Delta_d8_0055 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAccessCheckByType" ascii wide fullword
        $api2 = "NtAlpcAcceptConnectPort" ascii wide fullword
        $api3 = "NtAlpcConnectPort" ascii wide fullword
        $api4 = "NtAlpcCreatePort" ascii wide fullword
        $api5 = "NtAlpcDeleteSecurityContext" ascii wide fullword
        $api6 = "NtAlpcQueryInformation" ascii wide fullword
        $api7 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api8 = "NtAlpcSetInformation" ascii wide fullword
        $api9 = "NtCreateFile" ascii wide fullword
        $api10 = "NtCreateMutant" ascii wide fullword
        $api11 = "NtCreateSemaphore" ascii wide fullword
        $api12 = "NtCreateTimer" ascii wide fullword
        $api13 = "NtDuplicateObject" ascii wide fullword
        $api14 = "NtDuplicateToken" ascii wide fullword
        $api15 = "NtImpersonateAnonymousToken" ascii wide fullword
        $api16 = "NtOpenEvent" ascii wide fullword
        $api17 = "NtOpenKeyEx" ascii wide fullword
        $api18 = "NtOpenMutant" ascii wide fullword
        $api19 = "NtOpenProcess" ascii wide fullword
        $api20 = "NtOpenProcessToken" ascii wide fullword
        $api21 = "NtQueryAttributesFile" ascii wide fullword
        $api22 = "NtQueryInformationFile" ascii wide fullword
        $api23 = "NtQueryInformationJobObject" ascii wide fullword
        $api24 = "NtQueryKey" ascii wide fullword
        $api25 = "NtQuerySecurityObject" ascii wide fullword
        $api26 = "NtSetInformationThread" ascii wide fullword
        $api27 = "NtSetTimerEx" ascii wide fullword
        $api28 = "NtUnmapViewOfSection" ascii wide fullword
        $api29 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $api30 = "NtWorkerFactoryWorkerReady" ascii wide fullword
        $api31 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $api32 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and (not $api32)
}

rule APIARY_kim_2018_Delta_d8_0056 {
    meta:
        dataset = "kim_2018"
        category = "Delta"
        d_min = 8
    strings:
        $api0 = "NtAccessCheck" ascii wide fullword
        $api1 = "NtAccessCheckByType" ascii wide fullword
        $api2 = "NtAlpcAcceptConnectPort" ascii wide fullword
        $api3 = "NtAlpcConnectPort" ascii wide fullword
        $api4 = "NtAlpcCreatePort" ascii wide fullword
        $api5 = "NtAlpcQueryInformation" ascii wide fullword
        $api6 = "NtAlpcSendWaitReceivePort" ascii wide fullword
        $api7 = "NtAlpcSetInformation" ascii wide fullword
        $api8 = "NtConnectPort" ascii wide fullword
        $api9 = "NtCreateFile" ascii wide fullword
        $api10 = "NtCreateMutant" ascii wide fullword
        $api11 = "NtCreateSemaphore" ascii wide fullword
        $api12 = "NtCreateTimer" ascii wide fullword
        $api13 = "NtDuplicateObject" ascii wide fullword
        $api14 = "NtDuplicateToken" ascii wide fullword
        $api15 = "NtImpersonateAnonymousToken" ascii wide fullword
        $api16 = "NtNotifyChangeKey" ascii wide fullword
        $api17 = "NtOpenEvent" ascii wide fullword
        $api18 = "NtOpenKeyEx" ascii wide fullword
        $api19 = "NtOpenProcessToken" ascii wide fullword
        $api20 = "NtQueryAttributesFile" ascii wide fullword
        $api21 = "NtQueryInformationFile" ascii wide fullword
        $api22 = "NtQueryInformationJobObject" ascii wide fullword
        $api23 = "NtQueryKey" ascii wide fullword
        $api24 = "NtQuerySecurityObject" ascii wide fullword
        $api25 = "NtReleaseMutant" ascii wide fullword
        $api26 = "NtRequestWaitReplyPort" ascii wide fullword
        $api27 = "NtSetInformationThread" ascii wide fullword
        $api28 = "NtSetTimerEx" ascii wide fullword
        $api29 = "NtTerminateProcess" ascii wide fullword
        $api30 = "NtUnmapViewOfSection" ascii wide fullword
        $api31 = "NtWaitForMultipleObjects" ascii wide fullword
        $api32 = "NtWaitForWorkViaWorkerFactory" ascii wide fullword
        $api33 = "NtWorkerFactoryWorkerReady" ascii wide fullword
        $api34 = "NtWow64GetCurrentProcessorNumberEx" ascii wide fullword
        $api35 = "NtQueryDirectoryFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and (not $api35)
}
