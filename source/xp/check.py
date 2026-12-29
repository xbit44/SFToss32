"""Check the final PE against the project's XP import and CPU baseline."""
import re
import struct
import subprocess


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


# Conservative scalar subset seen in the four programs. BSWAP is used by
# SFNetAdd32. Review new mnemonics before adding them, including x87 variants.
SCALAR = set("""
adc add and bswap bt call cmp dec div fdiv fld fnstsw fstp fucomp imul inc int3
ja jae jb jbe je jg jge jl jle jmp jne jns js lea mov movsx movzx mul neg nop
not or pop push ret rol ror sahf sar sbb seta setae setb setbe sete setg setge
setl setle setne setns sets shl shld shr shrd sub test xor
""".split())


def check_code(dump, start, code):
    """Require linear decoding of every byte of the executable section."""
    cursor = count = 0
    for line in dump.splitlines():
        if not re.match(r"^\s*[0-9a-f]+:", line):
            continue
        address, data = line.split(":", 1)
        raw, _, asm = data.partition("\t")
        instruction = bytes.fromhex(raw)
        require(int(address, 16) == start + cursor and instruction and
                instruction == code[cursor:cursor + len(instruction)],
                "disassembly does not match .text at " + address.strip())
        words = asm.split()
        # F3 A5 is the string copy REP MOVSD, distinct from SSE2 MOVSD.
        string_copy = instruction == b"\xf3\xa5" and words[:2] == ["rep", "movsd"]
        # The later 0F 1F encodings also disassemble as NOP.
        scalar = words and words[0] in SCALAR and (
            words[0] != "nop" or instruction in (b"\x90", b"\x66\x90"))
        require((scalar or string_copy) and
                not re.search(r"\b(?:[xyz]?mm|k)\d+\b", asm),
                "unreviewed CPU instruction " + line.strip())
        cursor += len(instruction)
        count += 1
    require(count and cursor == len(code), "incomplete .text disassembly")
    return count


def check_pe(data, policy):
    def read(fmt, offset):
        return struct.unpack_from("<" + fmt, data, offset)

    def u32(offset):
        return read("I", offset)[0]

    pe = u32(60)
    opt = pe + 24
    machine, nsec, timestamp = read("HHI", pe + 4)
    size, flags = read("HH", pe + 20)
    require(data[:2] == b"MZ" and data[pe:pe+4] == b"PE\0\0" and
            machine == 0x14c and flags & 0x2002 == 2 and
            size == 224 and read("H", opt)[0] == 0x10b, "expected i386 PE32 EXE")
    require(timestamp == 0, "nonzero COFF timestamp")
    require(read("HH", opt+40) == read("HH", opt+48) == (5, 1),
            "Windows OS and subsystem must both be 5.01")
    subsystem, dllflags = read("HH", opt+68)
    require(subsystem == policy["subsystem"], "wrong GUI/console subsystem")
    require(dllflags & 0x100 and bool(dllflags & 0x40) == policy["dynamic_base"],
            "unexpected NX or dynamic base setting")
    require(u32(opt+92) == 16, "unexpected data directories")

    def directory(index):
        return read("II", opt+96+8*index)

    require(all(directory(5)) and not flags & 1, "missing relocations")
    for index in (11, 13, 14):
        require(directory(index) == (0, 0), "bound imports, delay imports or CLR")

    sections = {}
    for i in range(nsec):
        header = opt + size + i*40
        name, length, va, raw_size, raw = read("8sIIII", header)
        name = name.rstrip(b"\0").decode("ascii")
        bits = u32(header + 36)
        require(name not in sections and raw + raw_size <= len(data), "bad section")
        require(bool(bits & 0x20000000) == (name == ".text") and
                not (name == ".text" and bits & 0x80000000),
                "only read-only .text may be executable")
        sections[name] = (va, length, raw, raw_size)
    require(list(sections) == policy["sections"], "unexpected PE sections")
    base, length, raw, raw_size = sections[".text"]
    require(0 < length <= raw_size and base <= u32(opt+16) < base+length,
            "invalid .text or entry point")
    code = data[raw:raw+length]

    def offset(rva):
        for va, size, ptr, stored in sections.values():
            if va <= rva < va + min(size, stored):
                return ptr + rva - va
        raise ValueError("unmapped import RVA")

    def string(rva):
        p = offset(rva)
        return data[p:data.index(b"\0", p)].decode("ascii")

    imports = {}
    table, size = directory(1)
    for pos in range(0, size, 20):
        lookup, stamp, chain, name, first = read("5I", offset(table+pos))
        if not any((lookup, stamp, chain, name, first)):
            break
        dll = string(name).upper()
        require(dll not in imports and first, "invalid import descriptor")
        names = []
        entry = lookup or first
        while True:
            value = u32(offset(entry))
            if not value:
                break
            require(not value & 0x80000000, "ordinal import")
            names.append(string(value+2))
            entry += 4
        imports[dll] = sorted(names)
    else:
        raise ValueError("unterminated import table")
    require(imports == policy["imports"], "XP import list changed: " + str(imports))
    return u32(opt+28) + base, code


def inspect(exe, policy, env):
    start, code = check_pe(exe.read_bytes(), policy)
    dump = subprocess.check_output(
        ["llvm-objdump", "-d", "-z", "-M", "intel", str(exe)], env=env, text=True)
    return check_code(dump, start, code)
