import argparse
import importlib
import importlib.util
import sys
from glob import glob

def load_module(language: str, category: str, item: str) -> type:
    spec = importlib.util.spec_from_file_location(item, f'{language}/{category}/{item}.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return getattr(module, item)

def parse_module_args(argument_string: str) -> tuple[str, dict]:
    split = str(argument_string).split(',')
    module = split[0]
    arguments = {}
    if (len(split) != 1):
        for item in split[1:]:
            key, _, value = item.partition('=')
            arguments[key] = value
    return module, arguments

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('-e', "--transformers", type=str, nargs='*', required=False, help='Transformers encrypt or encode the shellcode and is decrypted or decoded at runtime.')
    parser.add_argument('-s', "--shellcode", type=str, required=True, help='Specifies the raw binary shellcode file')
    parser.add_argument('-t', "--template", type=str, required=True, help='Template that the shellcode and deobfuscation code will be placed into.')
    parser.add_argument('-l', "--language", type=str, choices={"c","cs","ps1","vba", "rs", "go", "pas", "nim", "ts", "js", "java", "lua"}, required=True, help='Language used to write and compile')
    parser.add_argument('-f', "--obfuscator", type=str, required=False, help='Obfuscators transform the transformed shellcode bytes into other formats, such as strings.')
    parser.add_argument('-g', "--guardrails", type=str, nargs='*', required=False, help='Guardrails stop execution if some condition is met.')
    parser.add_argument('-r', "--resolver", type=str, required=False, default="static", help='Controls how Windows API calls are resolved.')
    parser.add_argument('-b', "--preprocessors", type=str, nargs='*', required=False, help='Preprocessors modify the shellcode but are self decoding.')
    parser.add_argument('-a', "--postprocessors", type=str, nargs='*', required=False, help='Postprocessors obfuscate the resulting exe or script, e.g. packers')
    parser.add_argument('-d', "--delivery", type=str, required=False, default="embedded", help='Delivery defines where the obfuscated shellcode is retrieved')
    parser.add_argument('-w', "--wrapper", type=str, required=False, default="main", help='Wrap execution template in other code for obfuscation')
    parser.add_argument('-o', "--output", type=str, required=False, default="output", help='Output file name')
    args = parser.parse_args()

    for flag, arguments in vars(args).items():
        if not arguments or flag in ['language', 'shellcode', 'output']:
            continue
        if arguments == 'list':
            if flag == 'preprocessors':
                modules = glob(f'common/{flag}*/*.py')
            else:
                modules = glob(f'{args.language}/{flag}*/*.py')
            print(f'Available {flag} for {args.language}:')
            for file in modules:
                print(f'  {file}')
            exit(0)

    shellcode = open(args.shellcode, 'rb').read()

    compilerOptions = []
    codeblocks = ''
    if args.language == 'cs':
        transformers = 'byte[] shellcode = {shellcode};'
    elif args.language == 'c':
        transformers = 'unsigned char *shellcode = {shellcode};'
    elif args.language == 'vba':
        transformers = 'shellcode = {shellcode}'
    elif args.language == 'ps1':
        transformers = '[Byte[]]$shellcode = {shellcode}'
    elif args.language == 'rs':
        transformers = 'let shellcode = {shellcode};'
    elif args.language == 'go':
        transformers = 'shellcode := {shellcode};'
    elif args.language == 'pas':
        transformers = 'shellcode := {shellcode};'
    elif args.language == 'nim':
        transformers = 'let shellcode = {shellcode};'
    elif args.language == 'ts':
        transformers = 'let shellcode: Uint8Array = {shellcode};'
    elif args.language == 'js':
        transformers = 'let shellcode = {shellcode};'
    elif args.language == 'java':
        transformers = 'byte[] shellcode = {shellcode};'
    elif args.language == 'lua':
        transformers = f'local shellcode = c.Array("c", 1, {shellcodeSize})({{shellcode}})'
    imports = []

    if args.preprocessors:
        for preprocessor in args.preprocessors:
            preprocessorItem, arguments = parse_module_args(preprocessor)
            preprocessorObject = load_module('common', 'preprocessors', preprocessorItem)(arguments)
            shellcode = preprocessorObject.apply(shellcode)

    shellcodeSize = len(shellcode)

    if args.transformers:
        for transformer in args.transformers:
            transformersItem, arguments = parse_module_args(transformer)
            transformersObject = load_module(args.language, 'transformers', transformersItem)(arguments)
            transformedShellcode = transformersObject.encode(shellcode)
            codeblocks += transformersObject.codeblock()
            transformers = transformersObject.transformer(transformers)
            compilerOptions += transformersObject.compilerOptions()
            imports += transformersObject.imports()
            shellcode = transformedShellcode

    # Obfuscate shellcode
    if args.obfuscator:
        obfuscator, arguments = parse_module_args(args.obfuscator)
        obfuscatorObject = load_module(args.language, 'obfuscators', obfuscator)(arguments)
        obfuscatedShellcode = obfuscatorObject.obfuscate(shellcode)
        codeblocks += obfuscatorObject.codeblock()
        transformers = obfuscatorObject.transformer(transformers)
        imports += obfuscatorObject.imports()
        compilerOptions += obfuscatorObject.compilerOptions()
        shellcode = obfuscatedShellcode

    # Add guardrails
    if args.guardrails:
        for guardrail in args.guardrails:
            guardrailItem, arguments = parse_module_args(guardrail)
            guardrailObject = load_module(args.language, 'guardrails', guardrailItem)(arguments)
            transformers = guardrailObject.transformer(transformers)
            codeblocks += guardrailObject.codeblock()
            imports += guardrailObject.imports()
            compilerOptions += guardrailObject.compilerOptions()

    deliveryItem, arguments = parse_module_args(args.delivery)
    deliveryObject = load_module(args.language, 'delivery', deliveryItem)(shellcode, arguments)
    codeblocks += deliveryObject.codeblock()
    transformers = deliveryObject.transformer(transformers)
    imports += deliveryObject.imports()
    compilerOptions += deliveryObject.compilerOptions()

    # Load template options
    template, arguments = parse_module_args(args.template)
    templateObject = load_module(args.language, 'templates', template)(arguments)
    compilerOptions += templateObject.compilerOptions()
    codeblocks = templateObject.codeblocks() + codeblocks
    imports = templateObject.imports() + imports
    templateCode = templateObject.template()

    resolver, arguments = parse_module_args(args.resolver)
    resolverObject = load_module(args.language, 'resolvers', resolver)(arguments)
    formattedTemplate = resolverObject.template(templateCode, transformers, shellcodeSize)
    codeblocks = resolverObject.codeblocks() + codeblocks
    imports = resolverObject.imports() + imports
    compilerOptions = resolverObject.compilerOptions() + compilerOptions

    # Load wrapper
    wrapper, arguments = parse_module_args(args.wrapper)
    wrapperObject = load_module(args.language, 'wrappers', wrapper)(arguments)
    compilerOptions += wrapperObject.compilerOptions()
    imports = wrapperObject.imports() + imports

    # Remove duplicates while retaining order
    if args.language == 'pas':
        imports = ','.join(list(dict.fromkeys(imports)))
    elif args.language == 'go':
        imports = '\n'.join([f'"{x}"' for x in list(dict.fromkeys(imports))])
    else:
        imports = '\n'.join(list(dict.fromkeys(imports)))


    formattedCode = wrapperObject.template().format(imports=imports, codeblocks=codeblocks, template=formattedTemplate)

    compiler = importlib.import_module(f'{args.language}.utils.compiler')
    compilerOptions = list(dict.fromkeys(compilerOptions))
    outfile = compiler.compile(formattedCode, args.output, compilerOptions)

    if args.postprocessors:
        for postprocessor in args.postprocessors:
            postprocessorItem, arguments = parse_module_args(postprocessor)
            postprocessorObject = load_module(args.language, 'postprocessors', postprocessorItem)(arguments)
            postprocessorFunction = getattr(postprocessorObject, 'apply')
            postprocessorFunction(outfile)

if __name__ == "__main__":
    main()

