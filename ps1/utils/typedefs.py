typedefs = {
    "VirtualAlloc":"IntPtr VirtualAlloc(IntPtr lpAddress, ulong dwSize, uint flAllocationType, uint flProtect);",
    "CreateThread":"IntPtr CreateThread(IntPtr lpThreadAttributes, uint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);",
    "WaitForSingleObject":"uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);",
    "VirtualProtect":"bool VirtualProtect(IntPtr lpAddress, ulong dwSize, uint flNewProtect, out uint lpflOldProtect);",
    "VirtualAllocEx":"IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, ulong dwSize, uint flAllocationType, uint flProtect);",
    "WriteProcessMemory":"bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, ulong nSize, IntPtr lpNumberOfBytesWritten);",
    "VirtualProtectEx":"bool VirtualProtectEx(IntPtr hProcess, IntPtr lpAddress, ulong dwSize, uint flNewProtect, out uint lpflOldProtect);",
    "CreateProcessW":"bool CreateProcessW(IntPtr lpApplicationName, IntPtr lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, IntPtr lpCurrentDirectory, IntPtr lpStartupInfo, IntPtr lpProcessInformation);",
    "CreateRemoteThread":"IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, ulong dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, IntPtr lpThreadId);",
    "RtlZeroMemory":"void RtlZeroMemory(IntPtr Destination, ulong Length);",
    "CloseHandle":"bool CloseHandle(IntPtr hObject);",
    "ReadProcessMemory":"bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, ulong nSize, IntPtr lpNumberOfBytesRead);",
    "ZwQueryInformationProcess":"uint ZwQueryInformationProcess(IntPtr processHandle, uint ProcessInformationClass, byte[] ProcessInformation, ulong ProcessInformationLength, IntPtr ReturnLength);",
    "ResumeThread":"uint ResumeThread(IntPtr hThread);"
}

delegates = {
    "WriteProcessMemory":"@([IntPtr], [IntPtr], [Byte[]], [Int32], [IntPtr])",
    "CreateRemoteThread":"@([IntPtr], [IntPtr], [Int32], [IntPtr], [IntPtr], [Int32], [IntPtr]) ([IntPtr])",
    "VirtualAllocEx":"@([IntPtr], [IntPtr], [Int32], [Int32], [Int32]) ([IntPtr])",
    "WaitForSingleObject":"@([IntPtr], [UInt32])",
    "CloseHandle":"@([IntPtr])",
    "VirtualAlloc":"@([IntPtr], [Int64], [Int32], [Int32]) ([IntPtr])",
    "CreateThread":"@([IntPtr], [Int32], [IntPtr], [IntPtr], [Int32], [UInt32].MakeByRefType()) ([IntPtr])",
    "VirtualProtectEx":"@([IntPtr], [IntPtr], [Int64], [Int32], [Int32].MakeByRefType()) ([bool])",
    "ReadProcessMemory":"@([IntPtr], [IntPtr], [Byte[]], [Int], [IntPtr]) ([Bool])",
    "ZwQueryInformationProcess":"@([IntPtr], [Int], [Byte[]], [UInt32], [UInt32]) ([Int])",
    "ResumeThread":"@([IntPtr]) ([Int32])",
    "CreateProcessW":"@([IntPtr], [IntPtr], [IntPtr], [IntPtr], [bool], [Uint32], [IntPtr], [IntPtr], [IntPtr], [IntPtr]) ([Bool])",
    "RtlZeroMemory":"@([IntPtr], [Int64])"
}