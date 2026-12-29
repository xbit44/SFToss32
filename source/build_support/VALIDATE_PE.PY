#!/usr/bin/env python3
from pathlib import Path
import struct, subprocess, re, sys, hashlib, os

exe=Path(sys.argv[1] if len(sys.argv)>1 else 'bin/SFTOSS32.EXE')
b=exe.read_bytes()
fail=[]
if b[:2]!=b'MZ': fail.append('missing MZ')
else:
    pe=struct.unpack_from('<I',b,0x3c)[0]
    if b[pe:pe+4]!=b'PE\0\0': fail.append('missing PE')
    else:
        coff=pe+4
        machine,nsec=struct.unpack_from('<HH',b,coff)
        optsz=struct.unpack_from('<H',b,coff+16)[0]
        opt=coff+20
        magic=struct.unpack_from('<H',b,opt)[0]
        osver=struct.unpack_from('<HH',b,opt+40)
        subver=struct.unpack_from('<HH',b,opt+48)
        subsystem=struct.unpack_from('<H',b,opt+68)[0]
        dllchars=struct.unpack_from('<H',b,opt+70)[0]
        dirs=opt+96
        reloc=struct.unpack_from('<II',b,dirs+5*8)
        clr=struct.unpack_from('<II',b,dirs+14*8)
        if machine!=0x14c: fail.append(f'machine {machine:#x}')
        if magic!=0x10b: fail.append(f'magic {magic:#x}')
        if osver!=(5,1): fail.append(f'OS version {osver}')
        if subver!=(5,1): fail.append(f'subsystem version {subver}')
        if subsystem!=3: fail.append(f'subsystem {subsystem}')
        if clr!=(0,0): fail.append('CLR header present')
        if not dllchars&0x40 or 0 in reloc: fail.append('ASLR or relocations missing')
        if not dllchars&0x100: fail.append('DEP/NX missing')
        sect=opt+optsz
        names=[]
        for i in range(nsec):
            o=sect+i*40
            name=b[o:o+8].split(b'\0',1)[0].decode('ascii','replace')
            chars=struct.unpack_from('<I',b,o+36)[0]
            names.append(name)
            if chars&0x20000000 and chars&0x80000000: fail.append(f'RWX section {name}')
        if names!=['.text','.rdata','.data','.reloc']: fail.append(f'unexpected sections {names}')

objdump=os.environ.get('OBJDUMP', 'llvm-objdump')
out=subprocess.check_output([objdump,'-p',str(exe)],text=True,errors='replace')
dlls=[x.lower() for x in re.findall(r'DLL Name:\s*(\S+)',out)]
if dlls!=['kernel32.dll','msvcrt.dll']: fail.append(f'DLL imports {dlls}')
for bad in ('ucrtbase','vcruntime','msvcp','api-ms-win-crt','chkstk'):
    if bad in out.lower(): fail.append(f'forbidden import/text {bad}')
dis=subprocess.check_output([objdump,'-d','--no-show-raw-insn',str(exe)],text=True,errors='replace')
if re.search(r'\b([xyz]?mm[0-9]+|movdqa|movdqu|xorps|pxor|avx|v[a-z0-9]+ps)\b',dis,re.I):
    fail.append('MMX/SSE/SSE2/AVX instruction found')
if b'1.07\0' not in b or b'Beta 2\0' not in b: fail.append('version strings missing')
print('SHA-256',hashlib.sha256(b).hexdigest())
if fail:
    print('NO-GO')
    for x in fail: print('-',x)
    raise SystemExit(1)
print('PASS: PE32/i386, XP 5.1 headers, conventional sections, relocations, imports, no CLR, no SSE')
