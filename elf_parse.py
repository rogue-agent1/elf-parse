#!/usr/bin/env python3
"""ELF binary file parser — read headers and sections."""
import sys, struct

def parse_elf(path):
    with open(path, 'rb') as f:
        magic = f.read(4)
        if magic != b'\x7fELF': print("Not an ELF file"); return
        ei_class = struct.unpack('B', f.read(1))[0]
        ei_data = struct.unpack('B', f.read(1))[0]
        bits = 64 if ei_class == 2 else 32
        endian = '<' if ei_data == 1 else '>'
        f.read(10)  # padding
        e_type, e_machine = struct.unpack(f'{endian}HH', f.read(4))
        types = {1:'Relocatable',2:'Executable',3:'Shared object',4:'Core'}
        machines = {3:'x86',62:'x86-64',183:'AArch64',8:'MIPS',40:'ARM'}
        f.read(4)  # version
        if bits == 64:
            e_entry, e_phoff, e_shoff = struct.unpack(f'{endian}QQQ', f.read(24))
        else:
            e_entry, e_phoff, e_shoff = struct.unpack(f'{endian}III', f.read(12))
        f.read(4)  # flags
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(f'{endian}HHHHHH', f.read(12))
        print(f"ELF Header:")
        print(f"  Class:        ELF{bits}")
        print(f"  Endian:       {'Little' if ei_data==1 else 'Big'}")
        print(f"  Type:         {types.get(e_type, f'Unknown({e_type})')}")
        print(f"  Machine:      {machines.get(e_machine, f'Unknown({e_machine})')}")
        print(f"  Entry point:  0x{e_entry:x}")
        print(f"  Sections:     {e_shnum}")
        print(f"  Programs:     {e_phnum}")
        # Read section headers
        if e_shnum and e_shoff:
            f.seek(e_shoff)
            sections = []
            for _ in range(e_shnum):
                if bits == 64:
                    sh = struct.unpack(f'{endian}IIQQQQIIQQ', f.read(64))
                else:
                    sh = struct.unpack(f'{endian}IIIIIIIIII', f.read(40)) + (0,0)
                sections.append(sh)
            # Read string table
            if e_shstrndx < len(sections):
                str_off = sections[e_shstrndx][4 if bits==64 else 4]
                str_size = sections[e_shstrndx][5 if bits==64 else 5]
                f.seek(str_off)
                strtab = f.read(str_size)
                print(f"\nSections:")
                print(f"  {'Name':20s} {'Size':>10} {'Offset':>12}")
                for sh in sections:
                    name_idx = sh[0]
                    name = strtab[name_idx:strtab.index(b'\x00',name_idx)].decode(errors='replace')
                    size = sh[5 if bits==64 else 5]
                    offset = sh[4 if bits==64 else 4]
                    if name: print(f"  {name:20s} {size:>10,} 0x{offset:>10x}")

if __name__ == '__main__':
    if len(sys.argv) < 2: print("Usage: elf_parse.py <binary>"); sys.exit(1)
    parse_elf(sys.argv[1])
