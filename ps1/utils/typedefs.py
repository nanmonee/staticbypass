typedefs = {
    "VirtualAlloc":"IntPtr VirtualAlloc(IntPtr lpAddress, ulong dwSize, uint flAllocationType, uint flProtect);",
    "CreateThread":"IntPtr CreateThread(IntPtr lpThreadAttributes, uint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);",
    "WaitForSingleObject":"uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);",
}

delegates = {
    "WriteProcessMemory":"@([IntPtr], [IntPtr], [Byte[]], [Int32], [IntPtr])",
    "CreateRemoteThread":"@([IntPtr], [Int32], [IntPtr], [IntPtr], [IntPtr], [Int32], [IntPtr]) ([IntPtr])",
    "VirtualAllocEx":"@([IntPtr], [IntPtr], [Int32], [Int32], [Int32]) ([IntPtr])",
    "WaitForSingleObject":"@([IntPtr], [UInt32])",
    "CloseHandle":"@([IntPtr])",
    "VirtualAlloc":"@([IntPtr], [Int64], [Int32], [Int32]) ([IntPtr])",
    "CreateThread":"@([IntPtr], [Int32], [IntPtr], [IntPtr], [Int32], [UInt32].MakeByRefType()) ([IntPtr])",
}