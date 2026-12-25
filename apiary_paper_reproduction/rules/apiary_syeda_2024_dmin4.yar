/*
 * APIARY Automatic YARA Rule Generator (Paper Algorithm 1 Reproduction)
 * Dataset: syeda_2024 | d_MIN = 4
 * Raw Models: 196 | Synthesized Models: 156 (-20.41%)
 * Category Counts (Synthesized): Lambda=131, Delta=24, Gamma=0, Nu=1
 */


rule APIARY_syeda_2024_Lambda_d4_0001 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "LdrLoadDll" ascii wide fullword
        $api1 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0002 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateActCtxW" ascii wide fullword
        $api1 = "SetErrorMode" ascii wide fullword
        $api2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api3 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0003 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "WSAStartup" ascii wide fullword
        $api1 = "__exception__" ascii wide fullword
        $api2 = "closesocket" ascii wide fullword
        $api3 = "setsockopt" ascii wide fullword
        $api4 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0004 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "NtDelayExecution" ascii wide fullword
        $api1 = "WSAStartup" ascii wide fullword
        $api2 = "__exception__" ascii wide fullword
        $api3 = "setsockopt" ascii wide fullword
        $api4 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0005 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "NtDelayExecution" ascii wide fullword
        $api1 = "WSAStartup" ascii wide fullword
        $api2 = "closesocket" ascii wide fullword
        $api3 = "setsockopt" ascii wide fullword
        $api4 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0006 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "ShellExecuteExW" ascii wide fullword
        $api2 = "WSAStartup" ascii wide fullword
        $api3 = "closesocket" ascii wide fullword
        $api4 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0007 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetSystemInfo" ascii wide fullword
        $api1 = "NtDelayExecution" ascii wide fullword
        $api2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api3 = "WSAStartup" ascii wide fullword
        $api4 = "closesocket" ascii wide fullword
        $api5 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0008 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "OleInitialize" ascii wide fullword
        $api5 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0009 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetTimeZoneInformation" ascii wide fullword
        $api1 = "GetUserNameW" ascii wide fullword
        $api2 = "LookupPrivilegeValueW" ascii wide fullword
        $api3 = "OleInitialize" ascii wide fullword
        $api4 = "closesocket" ascii wide fullword
        $api5 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0010 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "LookupPrivilegeValueW" ascii wide fullword
        $api1 = "MessageBoxTimeoutA" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "RegEnumKeyW" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0011 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetFileInformationByHandleEx" ascii wide fullword
        $api3 = "WSAStartup" ascii wide fullword
        $api4 = "closesocket" ascii wide fullword
        $api5 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0012 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "WSAStartup" ascii wide fullword
        $api3 = "closesocket" ascii wide fullword
        $api4 = "setsockopt" ascii wide fullword
        $api5 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0013 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "GetUserNameW" ascii wide fullword
        $api2 = "RegSetValueExW" ascii wide fullword
        $api3 = "WSAStartup" ascii wide fullword
        $api4 = "closesocket" ascii wide fullword
        $api5 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0014 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetTimeZoneInformation" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0015 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileSizeEx" ascii wide fullword
        $api2 = "LookupPrivilegeValueW" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtDeviceIoControlFile" ascii wide fullword
        $api5 = "RegSetValueExW" ascii wide fullword
        $api6 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0016 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "OleInitialize" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0017 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtDeviceIoControlFile" ascii wide fullword
        $api5 = "ShellExecuteExW" ascii wide fullword
        $api6 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0018 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetComputerNameA" ascii wide fullword
        $api3 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "SendNotifyMessageA" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0019 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoGetClassObject" ascii wide fullword
        $api1 = "GetUserNameW" ascii wide fullword
        $api2 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api3 = "RegSetValueExW" ascii wide fullword
        $api4 = "__exception__" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0020 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "LookupPrivilegeValueW" ascii wide fullword
        $api1 = "NtDelayExecution" ascii wide fullword
        $api2 = "RegQueryValueExA" ascii wide fullword
        $api3 = "RegSetValueExW" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0021 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "NtOpenThread" ascii wide fullword
        $api5 = "ShellExecuteExW" ascii wide fullword
        $api6 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0022 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetFileSizeEx" ascii wide fullword
        $api1 = "GetSystemInfo" ascii wide fullword
        $api2 = "NtProtectVirtualMemory" ascii wide fullword
        $api3 = "RegCloseKey" ascii wide fullword
        $api4 = "RegOpenKeyExA" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0023 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "NtCreateMutant" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "NtSetInformationFile" ascii wide fullword
        $api5 = "NtTerminateProcess" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0024 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "GetComputerNameA" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "OutputDebugStringA" ascii wide fullword
        $api4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api5 = "ShellExecuteExW" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0025 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetFileInformationByHandleEx" ascii wide fullword
        $api3 = "GetTimeZoneInformation" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0026 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "NtDeviceIoControlFile" ascii wide fullword
        $api3 = "WSAStartup" ascii wide fullword
        $api4 = "closesocket" ascii wide fullword
        $api5 = "setsockopt" ascii wide fullword
        $api6 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0027 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetNativeSystemInfo" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "NtTerminateProcess" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0028 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "NtGetContextThread" ascii wide fullword
        $api4 = "NtOpenThread" ascii wide fullword
        $api5 = "NtSuspendThread" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0029 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetNativeSystemInfo" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "NtGetContextThread" ascii wide fullword
        $api3 = "NtSuspendThread" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0030 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtGetContextThread" ascii wide fullword
        $api5 = "NtSuspendThread" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0031 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "LdrGetDllHandle" ascii wide fullword
        $api2 = "NtFreeVirtualMemory" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "NtTerminateProcess" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0032 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetFileInformationByHandleEx" ascii wide fullword
        $api3 = "GetTimeZoneInformation" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0033 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "RegSetValueExW" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0034 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "LookupPrivilegeValueW" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0035 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetTimeZoneInformation" ascii wide fullword
        $api4 = "GetUserNameW" ascii wide fullword
        $api5 = "NtOpenThread" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0036 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetNativeSystemInfo" ascii wide fullword
        $api1 = "NtCreateMutant" ascii wide fullword
        $api2 = "NtDeviceIoControlFile" ascii wide fullword
        $api3 = "NtOpenFile" ascii wide fullword
        $api4 = "RegOpenKeyExA" ascii wide fullword
        $api5 = "RegQueryValueExA" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0037 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetFileInformationByHandle" ascii wide fullword
        $api1 = "NtCreateMutant" ascii wide fullword
        $api2 = "NtGetContextThread" ascii wide fullword
        $api3 = "NtOpenFile" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "NtSuspendThread" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0038 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoGetClassObject" ascii wide fullword
        $api1 = "CoInitializeSecurity" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetUserNameW" ascii wide fullword
        $api6 = "OleInitialize" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0039 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetUserNameExW" ascii wide fullword
        $api1 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api2 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api3 = "RegSetValueExW" ascii wide fullword
        $api4 = "ShellExecuteExW" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0040 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoGetClassObject" ascii wide fullword
        $api1 = "CoInitializeSecurity" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtDeviceIoControlFile" ascii wide fullword
        $api5 = "NtOpenThread" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0041 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetNativeSystemInfo" ascii wide fullword
        $api1 = "NtCreateMutant" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtDeviceIoControlFile" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "RegCloseKey" ascii wide fullword
        $api6 = "RegQueryValueExA" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0042 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "LookupPrivilegeValueW" ascii wide fullword
        $api2 = "NtDeviceIoControlFile" ascii wide fullword
        $api3 = "ShellExecuteExW" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "setsockopt" ascii wide fullword
        $api7 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0043 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetFileSizeEx" ascii wide fullword
        $api4 = "NtReadFile" ascii wide fullword
        $api5 = "NtWriteFile" ascii wide fullword
        $api6 = "RegSetValueExW" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0044 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoGetClassObject" ascii wide fullword
        $api2 = "CreateDirectoryW" ascii wide fullword
        $api3 = "CreateProcessInternalW" ascii wide fullword
        $api4 = "OleInitialize" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0045 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0046 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoGetClassObject" ascii wide fullword
        $api2 = "CoInitializeSecurity" ascii wide fullword
        $api3 = "CoUninitialize" ascii wide fullword
        $api4 = "CryptAcquireContextW" ascii wide fullword
        $api5 = "GetFileInformationByHandle" ascii wide fullword
        $api6 = "GetNativeSystemInfo" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0047 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "NtGetContextThread" ascii wide fullword
        $api4 = "NtOpenThread" ascii wide fullword
        $api5 = "NtSuspendThread" ascii wide fullword
        $api6 = "UuidCreate" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0048 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "NtDeviceIoControlFile" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0049 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetUserNameW" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "NtGetContextThread" ascii wide fullword
        $api6 = "NtSuspendThread" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0050 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "NtDeviceIoControlFile" ascii wide fullword
        $api3 = "UuidCreate" ascii wide fullword
        $api4 = "WSAStartup" ascii wide fullword
        $api5 = "closesocket" ascii wide fullword
        $api6 = "setsockopt" ascii wide fullword
        $api7 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0051 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "GetUserNameW" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "WSAStartup" ascii wide fullword
        $api7 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0052 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
        $api7 = "WriteConsoleA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0053 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "NtGetContextThread" ascii wide fullword
        $api4 = "NtOpenThread" ascii wide fullword
        $api5 = "NtSuspendThread" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0054 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "OleInitialize" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0055 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetFileInformationByHandle" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "LookupPrivilegeValueW" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtTerminateProcess" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0056 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "GetUserNameW" ascii wide fullword
        $api5 = "NtGetContextThread" ascii wide fullword
        $api6 = "NtSuspendThread" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0057 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "OleInitialize" ascii wide fullword
        $api6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api7 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0058 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "NtGetContextThread" ascii wide fullword
        $api3 = "NtQueryInformationFile" ascii wide fullword
        $api4 = "NtTerminateProcess" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0059 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoGetClassObject" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api4 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api5 = "RegSetValueExW" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0060 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetNativeSystemInfo" ascii wide fullword
        $api2 = "GetSystemInfo" ascii wide fullword
        $api3 = "NtFreeVirtualMemory" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "NtTerminateProcess" ascii wide fullword
        $api6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0061 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtOpenThread" ascii wide fullword
        $api4 = "RegSetValueExW" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0062 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtOpenThread" ascii wide fullword
        $api5 = "OleInitialize" ascii wide fullword
        $api6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api7 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0063 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetNativeSystemInfo" ascii wide fullword
        $api3 = "OutputDebugStringA" ascii wide fullword
        $api4 = "WSASocketW" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0064 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "GetUserNameW" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "NtGetContextThread" ascii wide fullword
        $api6 = "NtSuspendThread" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0065 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetUserNameW" ascii wide fullword
        $api6 = "__exception__" ascii wide fullword
        $api7 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0066 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "RegSetValueExW" ascii wide fullword
        $api6 = "WSAStartup" ascii wide fullword
        $api7 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0067 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetUserNameW" ascii wide fullword
        $api5 = "LookupPrivilegeValueW" ascii wide fullword
        $api6 = "NtDeviceIoControlFile" ascii wide fullword
        $api7 = "NtOpenThread" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0068 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0069 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtDeviceIoControlFile" ascii wide fullword
        $api5 = "WSAStartup" ascii wide fullword
        $api6 = "closesocket" ascii wide fullword
        $api7 = "setsockopt" ascii wide fullword
        $api8 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0070 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CreateThread" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api5 = "LookupPrivilegeValueW" ascii wide fullword
        $api6 = "RegQueryValueExA" ascii wide fullword
        $api7 = "ShellExecuteExW" ascii wide fullword
        $api8 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0071 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoGetClassObject" ascii wide fullword
        $api1 = "CoInitializeSecurity" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetTimeZoneInformation" ascii wide fullword
        $api6 = "GetUserNameW" ascii wide fullword
        $api7 = "__exception__" ascii wide fullword
        $api8 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0072 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetSystemInfo" ascii wide fullword
        $api2 = "GetSystemMetrics" ascii wide fullword
        $api3 = "NtCreateMutant" ascii wide fullword
        $api4 = "NtGetContextThread" ascii wide fullword
        $api5 = "NtProtectVirtualMemory" ascii wide fullword
        $api6 = "NtQuerySystemInformation" ascii wide fullword
        $api7 = "NtResumeThread" ascii wide fullword
        $api8 = "NtTerminateProcess" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0073 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtDeviceIoControlFile" ascii wide fullword
        $api4 = "NtTerminateProcess" ascii wide fullword
        $api5 = "RegDeleteKeyA" ascii wide fullword
        $api6 = "RegQueryValueExA" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0074 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetTimeZoneInformation" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0075 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "GetTimeZoneInformation" ascii wide fullword
        $api5 = "NtQueryInformationFile" ascii wide fullword
        $api6 = "NtQuerySystemInformation" ascii wide fullword
        $api7 = "NtResumeThread" ascii wide fullword
        $api8 = "NtWriteFile" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0076 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "GetTimeZoneInformation" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "WSAStartup" ascii wide fullword
        $api7 = "closesocket" ascii wide fullword
        $api8 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0077 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtDeviceIoControlFile" ascii wide fullword
        $api4 = "NtQueryInformationFile" ascii wide fullword
        $api5 = "NtTerminateProcess" ascii wide fullword
        $api6 = "RegQueryValueExA" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0078 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetTimeZoneInformation" ascii wide fullword
        $api6 = "GetUserNameW" ascii wide fullword
        $api7 = "OleInitialize" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0079 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "FindResourceExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "GetTempPathW" ascii wide fullword
        $api5 = "LookupPrivilegeValueW" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtGetContextThread" ascii wide fullword
        $api8 = "NtSuspendThread" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0080 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "NtCreateMutant" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtDuplicateObject" ascii wide fullword
        $api6 = "NtResumeThread" ascii wide fullword
        $api7 = "NtWriteFile" ascii wide fullword
        $api8 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0081 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileSizeEx" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "NtOpenThread" ascii wide fullword
        $api6 = "NtTerminateProcess" ascii wide fullword
        $api7 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api8 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0082 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "FindResourceExW" ascii wide fullword
        $api1 = "GetSystemMetrics" ascii wide fullword
        $api2 = "LoadResource" ascii wide fullword
        $api3 = "NtDelayExecution" ascii wide fullword
        $api4 = "NtFreeVirtualMemory" ascii wide fullword
        $api5 = "SetErrorMode" ascii wide fullword
        $api6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0083 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "GetTimeZoneInformation" ascii wide fullword
        $api4 = "NtQueryInformationFile" ascii wide fullword
        $api5 = "NtQuerySystemInformation" ascii wide fullword
        $api6 = "NtResumeThread" ascii wide fullword
        $api7 = "NtSetInformationFile" ascii wide fullword
        $api8 = "NtWriteFile" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0084 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoGetClassObject" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "LoadStringW" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtTerminateProcess" ascii wide fullword
        $api6 = "RegSetValueExW" ascii wide fullword
        $api7 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api8 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0085 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetUserNameExW" ascii wide fullword
        $api4 = "OleInitialize" ascii wide fullword
        $api5 = "RegQueryValueExA" ascii wide fullword
        $api6 = "RegSetValueExW" ascii wide fullword
        $api7 = "closesocket" ascii wide fullword
        $api8 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0086 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtGetContextThread" ascii wide fullword
        $api5 = "NtSuspendThread" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
        $api8 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0087 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "GetUserNameW" ascii wide fullword
        $api4 = "LookupPrivilegeValueW" ascii wide fullword
        $api5 = "OleInitialize" ascii wide fullword
        $api6 = "RegSetValueExW" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0088 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetNativeSystemInfo" ascii wide fullword
        $api6 = "GetTempPathW" ascii wide fullword
        $api7 = "LookupPrivilegeValueW" ascii wide fullword
        $api8 = "NtDelayExecution" ascii wide fullword
        $api9 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0089 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "GetUserNameExW" ascii wide fullword
        $api4 = "OleInitialize" ascii wide fullword
        $api5 = "RegEnumKeyW" ascii wide fullword
        $api6 = "RegSetValueExW" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "closesocket" ascii wide fullword
        $api9 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0090 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "NtDeviceIoControlFile" ascii wide fullword
        $api3 = "NtGetContextThread" ascii wide fullword
        $api4 = "UuidCreate" ascii wide fullword
        $api5 = "WSASocketW" ascii wide fullword
        $api6 = "WSAStartup" ascii wide fullword
        $api7 = "closesocket" ascii wide fullword
        $api8 = "setsockopt" ascii wide fullword
        $api9 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0091 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "GetUserNameExW" ascii wide fullword
        $api5 = "GetUserNameW" ascii wide fullword
        $api6 = "LookupPrivilegeValueW" ascii wide fullword
        $api7 = "OleInitialize" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
        $api9 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0092 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileSizeEx" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtDeviceIoControlFile" ascii wide fullword
        $api6 = "NtQueryInformationFile" ascii wide fullword
        $api7 = "NtWriteFile" ascii wide fullword
        $api8 = "RegQueryValueExA" ascii wide fullword
        $api9 = "RegSetValueExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0093 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtDeviceIoControlFile" ascii wide fullword
        $api5 = "NtGetContextThread" ascii wide fullword
        $api6 = "NtSuspendThread" ascii wide fullword
        $api7 = "ShellExecuteExW" ascii wide fullword
        $api8 = "UuidCreate" ascii wide fullword
        $api9 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0094 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetTimeZoneInformation" ascii wide fullword
        $api6 = "GetUserNameW" ascii wide fullword
        $api7 = "RegQueryValueExA" ascii wide fullword
        $api8 = "closesocket" ascii wide fullword
        $api9 = "socket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0095 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetNativeSystemInfo" ascii wide fullword
        $api2 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api3 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api4 = "NtOpenThread" ascii wide fullword
        $api5 = "NtQueryInformationFile" ascii wide fullword
        $api6 = "NtTerminateProcess" ascii wide fullword
        $api7 = "NtWriteFile" ascii wide fullword
        $api8 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api9 = "ShellExecuteExW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0096 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetNativeSystemInfo" ascii wide fullword
        $api6 = "LookupPrivilegeValueW" ascii wide fullword
        $api7 = "NtDelayExecution" ascii wide fullword
        $api8 = "NtGetContextThread" ascii wide fullword
        $api9 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0097 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "FindResourceExW" ascii wide fullword
        $api2 = "GetSystemInfo" ascii wide fullword
        $api3 = "GetSystemMetrics" ascii wide fullword
        $api4 = "GetTempPathW" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtProtectVirtualMemory" ascii wide fullword
        $api7 = "NtTerminateProcess" ascii wide fullword
        $api8 = "RegCloseKey" ascii wide fullword
        $api9 = "RegQueryValueExA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0098 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "NtDelayExecution" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "NtQueryInformationFile" ascii wide fullword
        $api5 = "NtResumeThread" ascii wide fullword
        $api6 = "NtTerminateProcess" ascii wide fullword
        $api7 = "RegCloseKey" ascii wide fullword
        $api8 = "RegQueryValueExA" ascii wide fullword
        $api9 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0099 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "FindResourceExW" ascii wide fullword
        $api5 = "GetFileInformationByHandle" ascii wide fullword
        $api6 = "LoadStringW" ascii wide fullword
        $api7 = "NtDelayExecution" ascii wide fullword
        $api8 = "NtGetContextThread" ascii wide fullword
        $api9 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0100 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "GetSystemInfo" ascii wide fullword
        $api1 = "GetSystemMetrics" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "LoadStringW" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "NtQueryInformationFile" ascii wide fullword
        $api6 = "NtResumeThread" ascii wide fullword
        $api7 = "NtTerminateProcess" ascii wide fullword
        $api8 = "NtWriteFile" ascii wide fullword
        $api9 = "RegOpenKeyExA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0101 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "LoadStringW" ascii wide fullword
        $api2 = "NtOpenFile" ascii wide fullword
        $api3 = "NtOpenThread" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "NtTerminateProcess" ascii wide fullword
        $api6 = "NtWriteFile" ascii wide fullword
        $api7 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api8 = "WSASocketW" ascii wide fullword
        $api9 = "WSAStartup" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0102 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "LoadStringW" ascii wide fullword
        $api4 = "NtOpenFile" ascii wide fullword
        $api5 = "NtProtectVirtualMemory" ascii wide fullword
        $api6 = "NtQueryInformationFile" ascii wide fullword
        $api7 = "NtResumeThread" ascii wide fullword
        $api8 = "NtSetInformationFile" ascii wide fullword
        $api9 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0103 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "GetSystemInfo" ascii wide fullword
        $api5 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api6 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api7 = "NtDeviceIoControlFile" ascii wide fullword
        $api8 = "NtProtectVirtualMemory" ascii wide fullword
        $api9 = "RegEnumKeyW" ascii wide fullword
        $api10 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0104 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetTimeZoneInformation" ascii wide fullword
        $api4 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api5 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api6 = "LookupPrivilegeValueW" ascii wide fullword
        $api7 = "OleInitialize" ascii wide fullword
        $api8 = "RegSetValueExW" ascii wide fullword
        $api9 = "ShellExecuteExW" ascii wide fullword
        $api10 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0105 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "NtDeviceIoControlFile" ascii wide fullword
        $api4 = "NtOpenThread" ascii wide fullword
        $api5 = "OleInitialize" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
        $api8 = "WSASocketW" ascii wide fullword
        $api9 = "WSAStartup" ascii wide fullword
        $api10 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0106 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoGetClassObject" ascii wide fullword
        $api2 = "CoInitializeSecurity" ascii wide fullword
        $api3 = "FindResourceExW" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "LoadStringW" ascii wide fullword
        $api6 = "LookupPrivilegeValueW" ascii wide fullword
        $api7 = "NtDelayExecution" ascii wide fullword
        $api8 = "NtTerminateProcess" ascii wide fullword
        $api9 = "RegQueryValueExA" ascii wide fullword
        $api10 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0107 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "NtDelayExecution" ascii wide fullword
        $api6 = "NtOpenProcess" ascii wide fullword
        $api7 = "NtProtectVirtualMemory" ascii wide fullword
        $api8 = "NtQuerySystemInformation" ascii wide fullword
        $api9 = "NtResumeThread" ascii wide fullword
        $api10 = "RegCloseKey" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0108 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "LookupPrivilegeValueW" ascii wide fullword
        $api3 = "NtDeviceIoControlFile" ascii wide fullword
        $api4 = "ShellExecuteExW" ascii wide fullword
        $api5 = "UuidCreate" ascii wide fullword
        $api6 = "WSASocketW" ascii wide fullword
        $api7 = "WSAStartup" ascii wide fullword
        $api8 = "__exception__" ascii wide fullword
        $api9 = "closesocket" ascii wide fullword
        $api10 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0109 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "GetSystemInfo" ascii wide fullword
        $api6 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api7 = "NtGetContextThread" ascii wide fullword
        $api8 = "NtWriteFile" ascii wide fullword
        $api9 = "OleInitialize" ascii wide fullword
        $api10 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0110 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoUninitialize" ascii wide fullword
        $api1 = "CreateActCtxW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "FindResourceExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetSystemInfo" ascii wide fullword
        $api6 = "GetSystemMetrics" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtProtectVirtualMemory" ascii wide fullword
        $api9 = "NtTerminateProcess" ascii wide fullword
        $api10 = "__exception__" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0111 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetFileInformationByHandleEx" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "GetTimeZoneInformation" ascii wide fullword
        $api5 = "NtDuplicateObject" ascii wide fullword
        $api6 = "NtQueryInformationFile" ascii wide fullword
        $api7 = "NtQuerySystemInformation" ascii wide fullword
        $api8 = "NtResumeThread" ascii wide fullword
        $api9 = "NtWriteFile" ascii wide fullword
        $api10 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0112 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "GetFileInformationByHandle" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtCreateMutant" ascii wide fullword
        $api5 = "NtDuplicateObject" ascii wide fullword
        $api6 = "NtOpenFile" ascii wide fullword
        $api7 = "NtProtectVirtualMemory" ascii wide fullword
        $api8 = "NtQuerySystemInformation" ascii wide fullword
        $api9 = "NtResumeThread" ascii wide fullword
        $api10 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0113 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "GetTimeZoneInformation" ascii wide fullword
        $api3 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api4 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api5 = "LookupPrivilegeValueW" ascii wide fullword
        $api6 = "OleInitialize" ascii wide fullword
        $api7 = "RegSetValueExW" ascii wide fullword
        $api8 = "ShellExecuteExW" ascii wide fullword
        $api9 = "__exception__" ascii wide fullword
        $api10 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0114 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "LoadStringW" ascii wide fullword
        $api6 = "LookupPrivilegeValueW" ascii wide fullword
        $api7 = "NtQueryAttributesFile" ascii wide fullword
        $api8 = "NtResumeThread" ascii wide fullword
        $api9 = "SHGetFolderPathW" ascii wide fullword
        $api10 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0115 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api6 = "NtGetContextThread" ascii wide fullword
        $api7 = "NtProtectVirtualMemory" ascii wide fullword
        $api8 = "NtWriteFile" ascii wide fullword
        $api9 = "OleInitialize" ascii wide fullword
        $api10 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0116 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CreateProcessInternalW" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api5 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtOpenThread" ascii wide fullword
        $api8 = "NtProtectVirtualMemory" ascii wide fullword
        $api9 = "OleInitialize" ascii wide fullword
        $api10 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0117 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoUninitialize" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "LoadStringW" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtOpenFile" ascii wide fullword
        $api6 = "NtProtectVirtualMemory" ascii wide fullword
        $api7 = "NtQueryAttributesFile" ascii wide fullword
        $api8 = "NtQuerySystemInformation" ascii wide fullword
        $api9 = "NtResumeThread" ascii wide fullword
        $api10 = "SHGetFolderPathW" ascii wide fullword
        $api11 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0118 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "NtDuplicateObject" ascii wide fullword
        $api4 = "NtQueryInformationFile" ascii wide fullword
        $api5 = "NtQuerySystemInformation" ascii wide fullword
        $api6 = "NtReadFile" ascii wide fullword
        $api7 = "NtResumeThread" ascii wide fullword
        $api8 = "NtSetInformationFile" ascii wide fullword
        $api9 = "NtWriteFile" ascii wide fullword
        $api10 = "RegCloseKey" ascii wide fullword
        $api11 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0119 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "GetTempPathW" ascii wide fullword
        $api5 = "LoadStringW" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtOpenThread" ascii wide fullword
        $api8 = "NtProtectVirtualMemory" ascii wide fullword
        $api9 = "NtQueryInformationFile" ascii wide fullword
        $api10 = "NtTerminateProcess" ascii wide fullword
        $api11 = "NtWriteFile" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0120 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateActCtxW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindResourceExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetSystemMetrics" ascii wide fullword
        $api6 = "NtOpenFile" ascii wide fullword
        $api7 = "NtOpenProcess" ascii wide fullword
        $api8 = "NtProtectVirtualMemory" ascii wide fullword
        $api9 = "NtQuerySystemInformation" ascii wide fullword
        $api10 = "NtResumeThread" ascii wide fullword
        $api11 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0121 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "GetTimeZoneInformation" ascii wide fullword
        $api5 = "GetUserNameW" ascii wide fullword
        $api6 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api7 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api8 = "LookupPrivilegeValueW" ascii wide fullword
        $api9 = "RegSetValueExW" ascii wide fullword
        $api10 = "ShellExecuteExW" ascii wide fullword
        $api11 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0122 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "FindResourceExW" ascii wide fullword
        $api2 = "GetSystemInfo" ascii wide fullword
        $api3 = "GetSystemMetrics" ascii wide fullword
        $api4 = "LoadResource" ascii wide fullword
        $api5 = "NtCreateMutant" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtDuplicateObject" ascii wide fullword
        $api8 = "NtProtectVirtualMemory" ascii wide fullword
        $api9 = "NtQuerySystemInformation" ascii wide fullword
        $api10 = "OleInitialize" ascii wide fullword
        $api11 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0123 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "CreateDirectoryW" ascii wide fullword
        $api2 = "CryptAcquireContextW" ascii wide fullword
        $api3 = "FindFirstFileExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetTimeZoneInformation" ascii wide fullword
        $api6 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api7 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api8 = "OleInitialize" ascii wide fullword
        $api9 = "ShellExecuteExW" ascii wide fullword
        $api10 = "__exception__" ascii wide fullword
        $api11 = "closesocket" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0124 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateDirectoryW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "GetTempPathW" ascii wide fullword
        $api5 = "LoadStringW" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtOpenThread" ascii wide fullword
        $api8 = "NtQueryInformationFile" ascii wide fullword
        $api9 = "NtTerminateProcess" ascii wide fullword
        $api10 = "NtWriteFile" ascii wide fullword
        $api11 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0125 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "FindResourceExW" ascii wide fullword
        $api3 = "GetFileInformationByHandle" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "GetSystemMetrics" ascii wide fullword
        $api6 = "GetTempPathW" ascii wide fullword
        $api7 = "LoadStringW" ascii wide fullword
        $api8 = "NtDelayExecution" ascii wide fullword
        $api9 = "NtProtectVirtualMemory" ascii wide fullword
        $api10 = "NtQueryInformationFile" ascii wide fullword
        $api11 = "NtResumeThread" ascii wide fullword
        $api12 = "SHGetFolderPathW" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0126 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateProcessInternalW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "NtDuplicateObject" ascii wide fullword
        $api3 = "NtOpenThread" ascii wide fullword
        $api4 = "NtQueryInformationFile" ascii wide fullword
        $api5 = "NtQuerySystemInformation" ascii wide fullword
        $api6 = "NtReadFile" ascii wide fullword
        $api7 = "NtResumeThread" ascii wide fullword
        $api8 = "NtSetInformationFile" ascii wide fullword
        $api9 = "NtTerminateProcess" ascii wide fullword
        $api10 = "NtWriteFile" ascii wide fullword
        $api11 = "RegEnumKeyW" ascii wide fullword
        $api12 = "RegQueryValueExA" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0127 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CryptAcquireContextW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetNativeSystemInfo" ascii wide fullword
        $api4 = "LoadStringW" ascii wide fullword
        $api5 = "NtDeviceIoControlFile" ascii wide fullword
        $api6 = "NtOpenFile" ascii wide fullword
        $api7 = "NtQueryAttributesFile" ascii wide fullword
        $api8 = "NtResumeThread" ascii wide fullword
        $api9 = "RegCloseKey" ascii wide fullword
        $api10 = "SHGetFolderPathW" ascii wide fullword
        $api11 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api12 = "UuidCreate" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0128 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetTimeZoneInformation" ascii wide fullword
        $api2 = "GetUserNameW" ascii wide fullword
        $api3 = "LookupPrivilegeValueW" ascii wide fullword
        $api4 = "NtDeviceIoControlFile" ascii wide fullword
        $api5 = "NtGetContextThread" ascii wide fullword
        $api6 = "NtSuspendThread" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
        $api8 = "WSASocketW" ascii wide fullword
        $api9 = "WSAStartup" ascii wide fullword
        $api10 = "__exception__" ascii wide fullword
        $api11 = "closesocket" ascii wide fullword
        $api12 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0129 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CoInitializeSecurity" ascii wide fullword
        $api1 = "GetUserNameW" ascii wide fullword
        $api2 = "LookupPrivilegeValueW" ascii wide fullword
        $api3 = "NtDeviceIoControlFile" ascii wide fullword
        $api4 = "NtGetContextThread" ascii wide fullword
        $api5 = "NtSuspendThread" ascii wide fullword
        $api6 = "ShellExecuteExW" ascii wide fullword
        $api7 = "UuidCreate" ascii wide fullword
        $api8 = "WSASocketW" ascii wide fullword
        $api9 = "WSAStartup" ascii wide fullword
        $api10 = "__exception__" ascii wide fullword
        $api11 = "closesocket" ascii wide fullword
        $api12 = "setsockopt" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0130 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateActCtxW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "FindResourceExW" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetNativeSystemInfo" ascii wide fullword
        $api6 = "GetSystemMetrics" ascii wide fullword
        $api7 = "GetTempPathW" ascii wide fullword
        $api8 = "LoadStringW" ascii wide fullword
        $api9 = "NtDelayExecution" ascii wide fullword
        $api10 = "NtProtectVirtualMemory" ascii wide fullword
        $api11 = "NtQueryAttributesFile" ascii wide fullword
        $api12 = "NtResumeThread" ascii wide fullword
        $api13 = "RegCloseKey" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Lambda_d4_0131 {
    meta:
        dataset = "syeda_2024"
        category = "Lambda"
        d_min = 4
    strings:
        $api0 = "CreateActCtxW" ascii wide fullword
        $api1 = "CreateThread" ascii wide fullword
        $api2 = "FindFirstFileExW" ascii wide fullword
        $api3 = "GetComputerNameA" ascii wide fullword
        $api4 = "GetFileInformationByHandle" ascii wide fullword
        $api5 = "GetNativeSystemInfo" ascii wide fullword
        $api6 = "GetSystemMetrics" ascii wide fullword
        $api7 = "LoadStringW" ascii wide fullword
        $api8 = "NtCreateMutant" ascii wide fullword
        $api9 = "NtProtectVirtualMemory" ascii wide fullword
        $api10 = "NtQuerySystemInformation" ascii wide fullword
        $api11 = "NtResumeThread" ascii wide fullword
        $api12 = "NtTerminateProcess" ascii wide fullword
        $api13 = "RegCloseKey" ascii wide fullword
    condition:
        all of them
}

rule APIARY_syeda_2024_Delta_d4_0132 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "__exception__" ascii wide fullword
        $api1 = "LdrGetDllHandle" ascii wide fullword
    condition:
        $api0 and (not $api1)
}

rule APIARY_syeda_2024_Delta_d4_0133 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "LdrGetDllHandle" ascii wide fullword
        $api1 = "__exception__" ascii wide fullword
        $api2 = "GetFileSize" ascii wide fullword
        $api3 = "NtTerminateProcess" ascii wide fullword
    condition:
        $api0 and $api1 and (not $api2) and (not $api3)
}

rule APIARY_syeda_2024_Delta_d4_0134 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "LdrLoadDll" ascii wide fullword
        $api1 = "NtTerminateProcess" ascii wide fullword
        $api2 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api3 = "LdrGetDllHandle" ascii wide fullword
        $api4 = "WriteConsoleA" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and (not $api3) and (not $api4)
}

rule APIARY_syeda_2024_Delta_d4_0135 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "GetSystemInfo" ascii wide fullword
        $api1 = "LdrGetDllHandle" ascii wide fullword
        $api2 = "NtDeviceIoControlFile" ascii wide fullword
        $api3 = "NtTerminateProcess" ascii wide fullword
        $api4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api5 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and (not $api5)
}

rule APIARY_syeda_2024_Delta_d4_0136 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "GetFileSize" ascii wide fullword
        $api1 = "LdrGetDllHandle" ascii wide fullword
        $api2 = "LdrLoadDll" ascii wide fullword
        $api3 = "NtReadFile" ascii wide fullword
        $api4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api5 = "NtFreeVirtualMemory" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and (not $api5)
}

rule APIARY_syeda_2024_Delta_d4_0137 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "LdrGetDllHandle" ascii wide fullword
        $api1 = "LdrLoadDll" ascii wide fullword
        $api2 = "NtProtectVirtualMemory" ascii wide fullword
        $api3 = "NtTerminateProcess" ascii wide fullword
        $api4 = "SetErrorMode" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "GetSystemWindowsDirectoryW" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and (not $api6)
}

rule APIARY_syeda_2024_Delta_d4_0138 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CreateActCtxW" ascii wide fullword
        $api1 = "LdrLoadDll" ascii wide fullword
        $api2 = "LoadStringW" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "SetErrorMode" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "LdrGetDllHandle" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and (not $api6)
}

rule APIARY_syeda_2024_Delta_d4_0139 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "LdrGetDllHandle" ascii wide fullword
        $api1 = "LdrLoadDll" ascii wide fullword
        $api2 = "NtProtectVirtualMemory" ascii wide fullword
        $api3 = "NtTerminateProcess" ascii wide fullword
        $api4 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api5 = "GetSystemDirectoryW" ascii wide fullword
        $api6 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api7 = "RegCloseKey" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and (not $api5) and (not $api6) and (not $api7)
}

rule APIARY_syeda_2024_Delta_d4_0140 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "LdrGetDllHandle" ascii wide fullword
        $api1 = "LdrLoadDll" ascii wide fullword
        $api2 = "NtOpenProcess" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "NtQuerySystemInformation" ascii wide fullword
        $api5 = "NtTerminateProcess" ascii wide fullword
        $api6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api7 = "NtFreeVirtualMemory" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and (not $api7)
}

rule APIARY_syeda_2024_Delta_d4_0141 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "LdrGetDllHandle" ascii wide fullword
        $api1 = "LdrLoadDll" ascii wide fullword
        $api2 = "NtProtectVirtualMemory" ascii wide fullword
        $api3 = "NtTerminateProcess" ascii wide fullword
        $api4 = "SetErrorMode" ascii wide fullword
        $api5 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api6 = "WSAStartup" ascii wide fullword
        $api7 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and (not $api7)
}

rule APIARY_syeda_2024_Delta_d4_0142 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "FindResourceExW" ascii wide fullword
        $api1 = "LdrGetDllHandle" ascii wide fullword
        $api2 = "LdrLoadDll" ascii wide fullword
        $api3 = "NtProtectVirtualMemory" ascii wide fullword
        $api4 = "NtTerminateProcess" ascii wide fullword
        $api5 = "SetErrorMode" ascii wide fullword
        $api6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api7 = "NtFreeVirtualMemory" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and (not $api7)
}

rule APIARY_syeda_2024_Delta_d4_0143 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "GetSystemInfo" ascii wide fullword
        $api2 = "LdrGetDllHandle" ascii wide fullword
        $api3 = "LdrLoadDll" ascii wide fullword
        $api4 = "NtDelayExecution" ascii wide fullword
        $api5 = "NtTerminateProcess" ascii wide fullword
        $api6 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api7 = "NtFreeVirtualMemory" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and (not $api7)
}

rule APIARY_syeda_2024_Delta_d4_0144 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "FindResourceExW" ascii wide fullword
        $api1 = "LdrGetDllHandle" ascii wide fullword
        $api2 = "LdrLoadDll" ascii wide fullword
        $api3 = "NtFreeVirtualMemory" ascii wide fullword
        $api4 = "NtProtectVirtualMemory" ascii wide fullword
        $api5 = "NtTerminateProcess" ascii wide fullword
        $api6 = "SetErrorMode" ascii wide fullword
        $api7 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api8 = "NtQueryAttributesFile" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and (not $api8)
}

rule APIARY_syeda_2024_Delta_d4_0145 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CreateActCtxW" ascii wide fullword
        $api1 = "CreateProcessInternalW" ascii wide fullword
        $api2 = "GetSystemInfo" ascii wide fullword
        $api3 = "LdrLoadDll" ascii wide fullword
        $api4 = "LoadStringW" ascii wide fullword
        $api5 = "NtFreeVirtualMemory" ascii wide fullword
        $api6 = "NtProtectVirtualMemory" ascii wide fullword
        $api7 = "NtReadFile" ascii wide fullword
        $api8 = "SetErrorMode" ascii wide fullword
        $api9 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api10 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and (not $api10)
}

rule APIARY_syeda_2024_Delta_d4_0146 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetSystemDirectoryW" ascii wide fullword
        $api2 = "GetSystemInfo" ascii wide fullword
        $api3 = "LdrGetDllHandle" ascii wide fullword
        $api4 = "LdrLoadDll" ascii wide fullword
        $api5 = "NtCreateMutant" ascii wide fullword
        $api6 = "NtProtectVirtualMemory" ascii wide fullword
        $api7 = "NtQuerySystemInformation" ascii wide fullword
        $api8 = "NtTerminateProcess" ascii wide fullword
        $api9 = "SHGetFolderPathW" ascii wide fullword
        $api10 = "GetFileSize" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and (not $api10)
}

rule APIARY_syeda_2024_Delta_d4_0147 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "FindResourceExW" ascii wide fullword
        $api1 = "GetSystemMetrics" ascii wide fullword
        $api2 = "GetTempPathW" ascii wide fullword
        $api3 = "LdrGetDllHandle" ascii wide fullword
        $api4 = "LdrLoadDll" ascii wide fullword
        $api5 = "LoadResource" ascii wide fullword
        $api6 = "NtDelayExecution" ascii wide fullword
        $api7 = "NtFreeVirtualMemory" ascii wide fullword
        $api8 = "NtQueryAttributesFile" ascii wide fullword
        $api9 = "RegOpenKeyExA" ascii wide fullword
        $api10 = "GetFileSize" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and (not $api10)
}

rule APIARY_syeda_2024_Delta_d4_0148 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "FindFirstFileExW" ascii wide fullword
        $api1 = "GetFileSize" ascii wide fullword
        $api2 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api3 = "GetTempPathW" ascii wide fullword
        $api4 = "LdrLoadDll" ascii wide fullword
        $api5 = "LoadResource" ascii wide fullword
        $api6 = "NtFreeVirtualMemory" ascii wide fullword
        $api7 = "NtOpenFile" ascii wide fullword
        $api8 = "NtQueryDirectoryFile" ascii wide fullword
        $api9 = "NtQueryInformationFile" ascii wide fullword
        $api10 = "NtReadFile" ascii wide fullword
        $api11 = "NtSetInformationFile" ascii wide fullword
        $api12 = "NtWriteFile" ascii wide fullword
        $api13 = "RegCloseKey" ascii wide fullword
        $api14 = "SetErrorMode" ascii wide fullword
        $api15 = "LdrGetDllHandle" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and (not $api15)
}

rule APIARY_syeda_2024_Delta_d4_0149 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CreateActCtxW" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetNativeSystemInfo" ascii wide fullword
        $api3 = "GetSystemDirectoryW" ascii wide fullword
        $api4 = "GetSystemInfo" ascii wide fullword
        $api5 = "LdrGetDllHandle" ascii wide fullword
        $api6 = "LdrLoadDll" ascii wide fullword
        $api7 = "LoadStringW" ascii wide fullword
        $api8 = "NtDeviceIoControlFile" ascii wide fullword
        $api9 = "NtFreeVirtualMemory" ascii wide fullword
        $api10 = "NtOpenFile" ascii wide fullword
        $api11 = "NtProtectVirtualMemory" ascii wide fullword
        $api12 = "NtQueryDirectoryFile" ascii wide fullword
        $api13 = "RegCloseKey" ascii wide fullword
        $api14 = "RegOpenKeyExA" ascii wide fullword
        $api15 = "RegQueryValueExA" ascii wide fullword
        $api16 = "RtlAddVectoredContinueHandler" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and (not $api16)
}

rule APIARY_syeda_2024_Delta_d4_0150 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "GetSystemDirectoryW" ascii wide fullword
        $api6 = "GetSystemInfo" ascii wide fullword
        $api7 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api8 = "LdrGetDllHandle" ascii wide fullword
        $api9 = "LdrLoadDll" ascii wide fullword
        $api10 = "NtCreateMutant" ascii wide fullword
        $api11 = "NtDuplicateObject" ascii wide fullword
        $api12 = "NtFreeVirtualMemory" ascii wide fullword
        $api13 = "NtOpenProcess" ascii wide fullword
        $api14 = "NtProtectVirtualMemory" ascii wide fullword
        $api15 = "NtQueryDirectoryFile" ascii wide fullword
        $api16 = "NtQuerySystemInformation" ascii wide fullword
        $api17 = "NtReadFile" ascii wide fullword
        $api18 = "NtResumeThread" ascii wide fullword
        $api19 = "RegCloseKey" ascii wide fullword
        $api20 = "SetErrorMode" ascii wide fullword
        $api21 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api22 = "NtQueryAttributesFile" ascii wide fullword
        $api23 = "NtTerminateProcess" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and (not $api22) and (not $api23)
}

rule APIARY_syeda_2024_Delta_d4_0151 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetSystemDirectoryW" ascii wide fullword
        $api5 = "GetSystemInfo" ascii wide fullword
        $api6 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api7 = "LdrGetDllHandle" ascii wide fullword
        $api8 = "LdrLoadDll" ascii wide fullword
        $api9 = "NtCreateMutant" ascii wide fullword
        $api10 = "NtDuplicateObject" ascii wide fullword
        $api11 = "NtFreeVirtualMemory" ascii wide fullword
        $api12 = "NtOpenFile" ascii wide fullword
        $api13 = "NtOpenProcess" ascii wide fullword
        $api14 = "NtProtectVirtualMemory" ascii wide fullword
        $api15 = "NtQueryDirectoryFile" ascii wide fullword
        $api16 = "NtQueryInformationFile" ascii wide fullword
        $api17 = "NtQuerySystemInformation" ascii wide fullword
        $api18 = "NtReadFile" ascii wide fullword
        $api19 = "NtResumeThread" ascii wide fullword
        $api20 = "NtSetInformationFile" ascii wide fullword
        $api21 = "SetErrorMode" ascii wide fullword
        $api22 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api23 = "NtTerminateProcess" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and (not $api23)
}

rule APIARY_syeda_2024_Delta_d4_0152 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "CryptAcquireContextW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetSystemDirectoryW" ascii wide fullword
        $api5 = "GetSystemInfo" ascii wide fullword
        $api6 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api7 = "LdrGetDllHandle" ascii wide fullword
        $api8 = "LdrLoadDll" ascii wide fullword
        $api9 = "NtCreateMutant" ascii wide fullword
        $api10 = "NtDelayExecution" ascii wide fullword
        $api11 = "NtDuplicateObject" ascii wide fullword
        $api12 = "NtFreeVirtualMemory" ascii wide fullword
        $api13 = "NtOpenFile" ascii wide fullword
        $api14 = "NtOpenProcess" ascii wide fullword
        $api15 = "NtProtectVirtualMemory" ascii wide fullword
        $api16 = "NtQueryDirectoryFile" ascii wide fullword
        $api17 = "NtQuerySystemInformation" ascii wide fullword
        $api18 = "NtReadFile" ascii wide fullword
        $api19 = "NtResumeThread" ascii wide fullword
        $api20 = "RegCloseKey" ascii wide fullword
        $api21 = "SetErrorMode" ascii wide fullword
        $api22 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api23 = "NtTerminateProcess" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and (not $api23)
}

rule APIARY_syeda_2024_Delta_d4_0153 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CreateThread" ascii wide fullword
        $api1 = "FindFirstFileExW" ascii wide fullword
        $api2 = "GetFileInformationByHandle" ascii wide fullword
        $api3 = "GetFileSize" ascii wide fullword
        $api4 = "GetNativeSystemInfo" ascii wide fullword
        $api5 = "GetSystemDirectoryW" ascii wide fullword
        $api6 = "GetSystemInfo" ascii wide fullword
        $api7 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api8 = "LdrGetDllHandle" ascii wide fullword
        $api9 = "LdrLoadDll" ascii wide fullword
        $api10 = "LoadStringW" ascii wide fullword
        $api11 = "NtCreateMutant" ascii wide fullword
        $api12 = "NtDuplicateObject" ascii wide fullword
        $api13 = "NtFreeVirtualMemory" ascii wide fullword
        $api14 = "NtOpenProcess" ascii wide fullword
        $api15 = "NtProtectVirtualMemory" ascii wide fullword
        $api16 = "NtQueryAttributesFile" ascii wide fullword
        $api17 = "NtQueryDirectoryFile" ascii wide fullword
        $api18 = "NtQuerySystemInformation" ascii wide fullword
        $api19 = "NtReadFile" ascii wide fullword
        $api20 = "NtResumeThread" ascii wide fullword
        $api21 = "RegCloseKey" ascii wide fullword
        $api22 = "SetErrorMode" ascii wide fullword
        $api23 = "SetUnhandledExceptionFilter" ascii wide fullword
        $api24 = "CreateActCtxW" ascii wide fullword
        $api25 = "NtTerminateProcess" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and (not $api24) and (not $api25)
}

rule APIARY_syeda_2024_Delta_d4_0154 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "CreateActCtxW" ascii wide fullword
        $api3 = "CreateDirectoryW" ascii wide fullword
        $api4 = "CreateProcessInternalW" ascii wide fullword
        $api5 = "FindFirstFileExW" ascii wide fullword
        $api6 = "FindResourceExW" ascii wide fullword
        $api7 = "GetFileSize" ascii wide fullword
        $api8 = "GetNativeSystemInfo" ascii wide fullword
        $api9 = "GetSystemDirectoryW" ascii wide fullword
        $api10 = "GetSystemInfo" ascii wide fullword
        $api11 = "GetSystemMetrics" ascii wide fullword
        $api12 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api13 = "LdrGetDllHandle" ascii wide fullword
        $api14 = "LdrLoadDll" ascii wide fullword
        $api15 = "LoadResource" ascii wide fullword
        $api16 = "LoadStringW" ascii wide fullword
        $api17 = "NtCreateMutant" ascii wide fullword
        $api18 = "NtDelayExecution" ascii wide fullword
        $api19 = "NtDuplicateObject" ascii wide fullword
        $api20 = "NtFreeVirtualMemory" ascii wide fullword
        $api21 = "NtOpenFile" ascii wide fullword
        $api22 = "NtOpenProcess" ascii wide fullword
        $api23 = "NtProtectVirtualMemory" ascii wide fullword
        $api24 = "NtQueryAttributesFile" ascii wide fullword
        $api25 = "NtQueryDirectoryFile" ascii wide fullword
        $api26 = "NtQueryInformationFile" ascii wide fullword
        $api27 = "NtReadFile" ascii wide fullword
        $api28 = "NtWriteFile" ascii wide fullword
        $api29 = "OleInitialize" ascii wide fullword
        $api30 = "RegCloseKey" ascii wide fullword
        $api31 = "RegEnumKeyW" ascii wide fullword
        $api32 = "RegOpenKeyExA" ascii wide fullword
        $api33 = "SHGetFolderPathW" ascii wide fullword
        $api34 = "SetErrorMode" ascii wide fullword
        $api35 = "NtTerminateProcess" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and (not $api35)
}

rule APIARY_syeda_2024_Delta_d4_0155 {
    meta:
        dataset = "syeda_2024"
        category = "Delta"
        d_min = 4
    strings:
        $api0 = "CoCreateInstance" ascii wide fullword
        $api1 = "CoUninitialize" ascii wide fullword
        $api2 = "CreateActCtxW" ascii wide fullword
        $api3 = "CreateDirectoryW" ascii wide fullword
        $api4 = "CreateThread" ascii wide fullword
        $api5 = "DeleteFileW" ascii wide fullword
        $api6 = "FindFirstFileExW" ascii wide fullword
        $api7 = "FindResourceExW" ascii wide fullword
        $api8 = "GetFileInformationByHandleEx" ascii wide fullword
        $api9 = "GetFileSize" ascii wide fullword
        $api10 = "GetFileSizeEx" ascii wide fullword
        $api11 = "GetNativeSystemInfo" ascii wide fullword
        $api12 = "GetSystemDirectoryW" ascii wide fullword
        $api13 = "GetSystemMetrics" ascii wide fullword
        $api14 = "GetSystemWindowsDirectoryW" ascii wide fullword
        $api15 = "GetTempPathW" ascii wide fullword
        $api16 = "GetVolumeNameForVolumeMountPointW" ascii wide fullword
        $api17 = "GetVolumePathNamesForVolumeNameW" ascii wide fullword
        $api18 = "LdrGetDllHandle" ascii wide fullword
        $api19 = "LdrLoadDll" ascii wide fullword
        $api20 = "LoadResource" ascii wide fullword
        $api21 = "LoadStringW" ascii wide fullword
        $api22 = "NtCreateMutant" ascii wide fullword
        $api23 = "NtDelayExecution" ascii wide fullword
        $api24 = "NtDuplicateObject" ascii wide fullword
        $api25 = "NtFreeVirtualMemory" ascii wide fullword
        $api26 = "NtOpenFile" ascii wide fullword
        $api27 = "NtOpenProcess" ascii wide fullword
        $api28 = "NtProtectVirtualMemory" ascii wide fullword
        $api29 = "NtQueryAttributesFile" ascii wide fullword
        $api30 = "NtQueryDirectoryFile" ascii wide fullword
        $api31 = "NtQueryInformationFile" ascii wide fullword
        $api32 = "NtQuerySystemInformation" ascii wide fullword
        $api33 = "NtReadFile" ascii wide fullword
        $api34 = "NtWriteFile" ascii wide fullword
        $api35 = "OleInitialize" ascii wide fullword
        $api36 = "RegCloseKey" ascii wide fullword
        $api37 = "RegEnumKeyW" ascii wide fullword
        $api38 = "RegOpenKeyExA" ascii wide fullword
        $api39 = "RegQueryValueExA" ascii wide fullword
        $api40 = "SHGetFolderPathW" ascii wide fullword
        $api41 = "SetErrorMode" ascii wide fullword
        $api42 = "NtTerminateProcess" ascii wide fullword
    condition:
        $api0 and $api1 and $api2 and $api3 and $api4 and $api5 and $api6 and $api7 and $api8 and $api9 and $api10 and $api11 and $api12 and $api13 and $api14 and $api15 and $api16 and $api17 and $api18 and $api19 and $api20 and $api21 and $api22 and $api23 and $api24 and $api25 and $api26 and $api27 and $api28 and $api29 and $api30 and $api31 and $api32 and $api33 and $api34 and $api35 and $api36 and $api37 and $api38 and $api39 and $api40 and $api41 and (not $api42)
}

rule APIARY_syeda_2024_Nu_d4_0156 {
    meta:
        dataset = "syeda_2024"
        category = "Nu"
        d_min = 4
    strings:
        $api0 = "LdrGetDllHandle" ascii wide fullword
        $api1 = "LdrLoadDll" ascii wide fullword
        $api2 = "NtTerminateProcess" ascii wide fullword
        $api3 = "SetUnhandledExceptionFilter" ascii wide fullword
    condition:
        all of them
}
