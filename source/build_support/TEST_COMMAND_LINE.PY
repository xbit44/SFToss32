#!/usr/bin/env python3
from pathlib import Path
import re, subprocess, tempfile, textwrap

root=Path(__file__).resolve().parents[1]
src=(root/'src/RUNTIME.C').read_text()
m=re.search(r'static int parse_command_line\(char \*cmd,char \*\*argv,int maxargs\) \{.*?\n\}', src, re.S)
if not m:
    raise SystemExit('FAIL: parse_command_line not found')
func=m.group(0).replace('static int parse_command_line','int parse_command_line',1)
harness=r'''
#include <stdio.h>
#include <string.h>
FUNC
static int check(const char *input,int wantc,const char **wantv) {
    char buf[1024]; char *argv[16]; int argc,i;
    strcpy(buf,input); argc=parse_command_line(buf,argv,15);
    if(argc!=wantc){printf("FAIL argc input=[%s] got=%d want=%d\n",input,argc,wantc);return 1;}
    for(i=0;i<argc;i++) if(strcmp(argv[i],wantv[i])!=0){printf("FAIL argv[%d] input=[%s] got=[%s] want=[%s]\n",i,input,argv[i],wantv[i]);return 1;}
    return 0;
}
int main(void) {
    int bad=0;
    {const char *v[]={"SFTOSS32.EXE","-check","CHECK_ONLY.CFG"};bad+=check("SFTOSS32.EXE -check CHECK_ONLY.CFG",3,v);}
    {const char *v[]={"C:\\Program Files\\SFTOSS32\\SFTOSS32.EXE","-check","C:\\Test Data\\CHECK ONLY.CFG"};bad+=check("\"C:\\Program Files\\SFTOSS32\\SFTOSS32.EXE\" -check \"C:\\Test Data\\CHECK ONLY.CFG\"",3,v);}
    {const char *v[]={"SFTOSS32.EXE","-check"};bad+=check("  SFTOSS32.EXE\t-check   ",2,v);}
    {const char *v[]={"SFTOSS32.EXE","-preflight","SFTOSS32.CFG"};bad+=check("SFTOSS32.EXE -preflight SFTOSS32.CFG",3,v);}
    if(bad) return 1;
    puts("PASS: command-line parser handles multiple and quoted arguments");
    return 0;
}
'''.replace('FUNC',func)
with tempfile.TemporaryDirectory() as td:
    td=Path(td); c=td/'test.c'; exe=td/'test'; c.write_text(harness)
    subprocess.run(['cc','-std=c99','-Wall','-Wextra','-Werror',str(c),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
