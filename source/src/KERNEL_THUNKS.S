/*
 * i386 Win32 import thunks.
 *
 * lld-link's simple .DEF import library exposes undecorated cdecl link symbols,
 * while real Win32 KERNEL32 APIs use stdcall on 32-bit Windows. Each wrapper
 * provides the decorated stdcall symbol expected by C and tail-jumps through
 * the undecorated import-address-table slot. The real API returns directly to
 * the original caller and performs the correct stdcall stack cleanup.
 */
    .text

    .globl "_DeleteFileA@4"
"_DeleteFileA@4":
    jmp *__imp__DeleteFileA

    .globl "_ExitProcess@4"
"_ExitProcess@4":
    jmp *__imp__ExitProcess

    .globl "_GetCommandLineA@0"
"_GetCommandLineA@0":
    jmp *__imp__GetCommandLineA

    .globl "_GetCurrentProcessId@0"
"_GetCurrentProcessId@0":
    jmp *__imp__GetCurrentProcessId

    .globl "_GetFileAttributesA@4"
"_GetFileAttributesA@4":
    jmp *__imp__GetFileAttributesA

    .globl "_GetModuleFileNameA@12"
"_GetModuleFileNameA@12":
    jmp *__imp__GetModuleFileNameA

    .globl "_SetConsoleCtrlHandler@8"
"_SetConsoleCtrlHandler@8":
    jmp *__imp__SetConsoleCtrlHandler

    .globl "_Sleep@4"
"_Sleep@4":
    jmp *__imp__Sleep
