#!/usr/bin/env python3
from pathlib import Path
import subprocess, zlib, random, shutil
root=Path(__file__).resolve().parent.parent
runtime=(root/'src/RUNTIME.C').read_text()
start=runtime.index('/* Minimal raw-DEFLATE decoder')
end=runtime.index('static int parse_command_line',start)
chunk=runtime[start:end]
pre='''#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdint.h>\ntypedef unsigned char Bytef; typedef unsigned int uInt; typedef unsigned long uLong;\ntypedef struct z_stream_s { Bytef *next_in; uInt avail_in; uLong total_in; Bytef *next_out; uInt avail_out; uLong total_out; char *msg; void *state; void *zalloc; void *zfree; void *opaque; int data_type; uLong adler; uLong reserved; } z_stream;\n#define Z_OK 0\n#define Z_STREAM_END 1\n#define Z_STREAM_ERROR (-2)\n#define Z_DATA_ERROR (-3)\n#define Z_BUF_ERROR (-5)\n#define Z_FINISH 4\n'''
main='''\nint main(int argc,char**argv){ FILE*f; long n,m; unsigned char*in,*out,*exp; size_t got=0; if(argc!=4)return 2;\nf=fopen(argv[1],"rb"); if(!f)return 3; fseek(f,0,SEEK_END);n=ftell(f);fseek(f,0,SEEK_SET);in=malloc(n?n:1);if(!in||fread(in,1,n,f)!=(size_t)n)return 7;fclose(f);\nf=fopen(argv[2],"rb");if(!f)return 4;fseek(f,0,SEEK_END);m=ftell(f);fseek(f,0,SEEK_SET);exp=malloc(m?m:1);if(!exp||fread(exp,1,m,f)!=(size_t)m)return 8;fclose(f);out=malloc(m?m:1);if(!out)return 9;\nif(!sft_inflate_raw(in,n,out,m,&got)||got!=(size_t)m||memcmp(out,exp,m)!=0){fprintf(stderr,"FAIL got=%zu expected=%ld\\n",got,m);return 1;}\nf=fopen(argv[3],"wb");if(fwrite(out,1,got,f)!=got||fclose(f))return 10;printf("PASS %ld -> %zu\\n",n,got);return 0;}\n'''
work=root/'build'/'inflate_test_work'
if work.exists(): shutil.rmtree(work)
work.mkdir(parents=True)
source=work/'inflate_host_test.c'; source.write_text(pre+chunk+main)
exe=work/'inflate_host_test'
subprocess.run(['cc','-x','c','-std=c99','-O2','-Wall','-Wextra','-Wpedantic','-Werror',str(source),'-o',str(exe)],check=True)
rng=random.Random(12345)
cases={
 'text':b'The quick brown fox jumps over the lazy dog.\r\n'*1000,
 'binary':bytes(range(256))*300,
 'repeats':b'A'*70000+b'BCDEF'*1000,
 'random':bytes(rng.randrange(256) for _ in range(50000)),
}
for name,data in cases.items():
    raw=work/(name+'.raw'); raw.write_bytes(data)
    for mode in ('dynamic','fixed','stored'):
        if mode=='fixed': co=zlib.compressobj(6,zlib.DEFLATED,-15,8,zlib.Z_FIXED)
        elif mode=='stored': co=zlib.compressobj(0,zlib.DEFLATED,-15)
        else: co=zlib.compressobj(6,zlib.DEFLATED,-15)
        enc=co.compress(data)+co.flush()
        comp=work/(name+'.'+mode+'.deflate'); comp.write_bytes(enc)
        out=work/(name+'.'+mode+'.out')
        subprocess.run([str(exe),str(comp),str(raw),str(out)],check=True)
        if out.read_bytes()!=data: raise SystemExit('output mismatch')
print('PASS: 12 raw-DEFLATE regression cases')
