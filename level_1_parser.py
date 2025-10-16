import pefile
import sys

path = input("Input path to PE file:")
try:
    pe = pefile.PE(path)
except pefile.PEFormatError as e:
    print(f"Error:{e}")
    sys.exit(1)

def Format(x:int)->str:
    if x == 0x10b:
        return "PE_32(32 bit)"
    if x == 0x20b:
        return "PE_32+(64 bit)"
    else:
        return "Unknown format!"


def rva_to_va(a:int,b:int)->int:
    return a+b

def Architecture(a:int)->str:
    dict={0x014c:"x86 (32-bit Intel/AMD)",
          0x8664:"x64 (64-bit AMD/Intel)",
          0x01c0:"ARM (32-bit)",
          0x01c4:"ARM Thumb-2",
          0xAA64:"ARM64 / AArch64",
          0x0200:"Intel Itanium 64-bit",
          0x01f0:"PowerPC",
          0x01f1:"PowerPC FP"}

    return dict.get(a,"Unknown architecture!")



print(f"Image base is:{hex(pe.OPTIONAL_HEADER.ImageBase)}")
print(f"RVA is:{hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}")
print(f"VA is:{hex(rva_to_va(pe.OPTIONAL_HEADER.ImageBase,pe.OPTIONAL_HEADER.AddressOfEntryPoint))}")
print(Format(pe.OPTIONAL_HEADER.Magic))
print(f"Architecture is:{Architecture(pe.FILE_HEADER.Machine)}")
print(f"Number of sections:{pe.FILE_HEADER.NumberOfSections}")
print("\n\nSections:")
for section in pe.sections:
    print(f"Name of section:{section.Name}")
    print(f"Physical address of section:{section.PointerToRawData}")
    print(f"Virtual size of section:{section.Misc_VirtualSize}")
    print(f"Address of section(Virtual):{section.VirtualAddress}")
    print(f"Size of section in file:{section.SizeOfRawData}")

if hasattr(pe,"DIRECTORY_ENTRY_IMPORT"):
    for imp in pe.DIRECTORY_ENTRY_IMPORT:
        print(f"DLL:{imp.dll}")
        for names in imp.imports:
            print(f"\n\timports:{names.name}")
else:
    print("No imports!")

if hasattr(pe,"DIRECTORY_ENTRY_EXPORT"):
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        print(f"export name:{exp.name}")
else:
    print("No exports!")
