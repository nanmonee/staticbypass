import string
from ps1.utils.typedefs import typedefs

class static:
    def __init__(self, arguments):
        self.apicalls = {}

    def imports(self) -> list[str]:
        return []

    def compilerOptions(self) -> list[str]:
        return []
    
    def codeblocks(self) -> str:
        kernel32codeblock = """
$Kernel32 = @"
using System;
using System.Runtime.InteropServices;

public class Kernel32 {
        """
        ntdllcodeblock = """
$ntdll = @"
using System;
using System.Runtime.InteropServices;

public class ntdll {
        """
        for apicall in self.apicalls:
            if apicall[0:2] in ['Nt', 'Zw']:
                ntdllcodeblock += f"""
    [DllImport("ntdll.dll", CallingConvention = CallingConvention.StdCall)]
    public static extern {typedefs[apicall]}
"""
            else:
                kernel32codeblock += f"""
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern {typedefs[apicall]}
"""
        ntdllcodeblock += """
}
"@
Add-Type -TypeDefinition $ntdll -ErrorAction SilentlyContinue
"""
        kernel32codeblock += """
}
"@
Add-Type -TypeDefinition $Kernel32 -ErrorAction SilentlyContinue
"""
        return kernel32codeblock + ntdllcodeblock

    def template(self, templateCode, transformers, shellcodeSize):
        for _, field_name, _, _ in string.Formatter().parse(templateCode):
            if field_name is not None and field_name not in ['shellcodeSize', 'transformers']:
                self.apicalls[field_name] = ''
        self.resolve()
        return templateCode.format(transformers=transformers, shellcodeSize=shellcodeSize, **self.apicalls)

    def resolve(self):
        for apicall in self.apicalls:
            if apicall[0:2] in ['Nt', 'Zw']:
                self.apicalls[apicall] = f'[ntdll]::{apicall}'
            else:
                self.apicalls[apicall] = f'[Kernel32]::{apicall}'