typedefs = {
    "VirtualAlloc":"IntPtr VirtualAlloc(IntPtr lpAddress, ulong dwSize, uint flAllocationType, uint flProtect);",
    "CreateThread":"IntPtr CreateThread(IntPtr lpThreadAttributes, uint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);",
    "WaitForSingleObject":"uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);",
}

delegates = {
    "WriteProcessMemory":"@([IntPtr], [IntPtr], [Byte[]], [Int32], [IntPtr])",
    "CreateRemoteThread":"@([IntPtr], [Int32], [IntPtr], [IntPtr], [IntPtr], [Int32], [IntPtr]) ([IntPtr])",
    "VirtualAllocEx":"@([IntPtr], [IntPtr], [Int32], [Int32], [Int32]) ([IntPtr])",
    "WaitForSingleObject":"@([IntPtr], [Int32])",
    "CloseHandle":"@([IntPtr])",
    "CreateProcessA":"@([Byte[]], [Byte[]], [IntPtr], [IntPtr], [Boolean], [Int32], [IntPtr], [IntPtr], [IntPtr], [IntPtr])",
}