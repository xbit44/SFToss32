#ifndef SFTOSS32_WIN32_COMPAT_H
#define SFTOSS32_WIN32_COMPAT_H

#define _WIN32 1
#define NULL ((void *)0)
#define EOF (-1)
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#define MAX_PATH 260
#define INT_MAX 2147483647
#define LONG_MAX 2147483647L
#define INT32_MAX 2147483647
#define UINT16_MAX 65535
#define UINT32_MAX 4294967295u
#define UINT_MAX 4294967295u
#define SIZE_MAX 4294967295u
#define S_IFREG 0x8000
#define S_IFDIR 0x4000
#define S_ISDIR(m) (((m) & S_IFDIR) != 0)
#define EEXIST 17
#define ENOENT 2
#define _O_WRONLY 0x0001
#define _O_CREAT 0x0100
#define _O_EXCL 0x0400
#define _O_BINARY 0x8000
#define _S_IREAD 0x0100
#define _S_IWRITE 0x0080
#define CTRL_C_EVENT 0
#define CTRL_BREAK_EVENT 1
#define CTRL_CLOSE_EVENT 2
#define CTRL_LOGOFF_EVENT 5
#define CTRL_SHUTDOWN_EVENT 6
#define TRUE 1
#define FALSE 0
#define INVALID_FILE_ATTRIBUTES 0xffffffffUL
#define FILE_ATTRIBUTE_DIRECTORY 0x00000010UL
#define WINAPI __stdcall
#define __cdecl

#define MKDIR(p) _mkdir(p)
#define SLEEP_SECONDS(s) Sleep((DWORD)(s) * 1000u)
#define OPEN_EXCLUSIVE(path) _open((path), _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE)
#define WRITE_FD(fd, buf, len) _write((fd), (buf), (unsigned int)(len))
#define CLOSE_FD(fd) _close(fd)
#define FILE_FD(f) _fileno(f)
#define TRUNCATE_FD(fd, size) _chsize((fd), (long)(size))
#define PROCESS_ID() ((unsigned long)GetCurrentProcessId())
#define offsetof(type, member) ((size_t)&(((type *)0)->member))

typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef signed short int16_t;
typedef unsigned int uint32_t;
typedef signed int int32_t;
typedef unsigned long long uint64_t;
typedef signed long long int64_t;
typedef unsigned int size_t;
typedef signed int ssize_t;
typedef long time_t;
typedef unsigned long DWORD;
typedef int BOOL;
typedef void *HANDLE;
typedef unsigned char Bytef;
typedef unsigned int uInt;
typedef unsigned long uLong;
typedef __builtin_va_list va_list;
#define va_start(ap,last) __builtin_va_start(ap,last)
#define va_end(ap) __builtin_va_end(ap)
#define va_copy(dst,src) __builtin_va_copy(dst,src)

typedef struct _FILE {
    char *_ptr; int _cnt; char *_base; int _flag; int _file;
    int _charbuf; int _bufsiz; char *_tmpfname;
} FILE;
__declspec(dllimport) extern FILE _iob[];
#define stdin  (&_iob[0])
#define stdout (&_iob[1])
#define stderr (&_iob[2])

struct tm {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year;
    int tm_wday, tm_yday, tm_isdst;
};

struct stat {
    unsigned int st_dev;
    unsigned short st_ino;
    unsigned short st_mode;
    short st_nlink;
    short st_uid;
    short st_gid;
    unsigned short _st_pad;
    unsigned int st_rdev;
    long st_size;
    time_t st_atime;
    time_t st_mtime;
    time_t st_ctime;
};

struct dirent { char d_name[260]; };
typedef struct SFT_DIR DIR;

typedef void *(__cdecl *alloc_func)(void *, unsigned int, unsigned int);
typedef void (__cdecl *free_func)(void *, void *);
typedef struct z_stream_s {
    Bytef *next_in; uInt avail_in; uLong total_in;
    Bytef *next_out; uInt avail_out; uLong total_out;
    char *msg; void *state; alloc_func zalloc; free_func zfree; void *opaque;
    int data_type; uLong adler; uLong reserved;
} z_stream;
#define Z_OK 0
#define Z_STREAM_END 1
#define Z_STREAM_ERROR (-2)
#define Z_DATA_ERROR (-3)
#define Z_BUF_ERROR (-5)
#define Z_FINISH 4
#define MAX_WBITS 15
int sft_inflate_init2(z_stream *z, int bits);
int inflate(z_stream *z, int flush);
int inflateEnd(z_stream *z);
#define inflateInit2(z,bits) sft_inflate_init2((z),(bits))
uLong crc32(uLong crc, const Bytef *buf, uInt len);

void *malloc(size_t);
void *calloc(size_t,size_t);
void *realloc(void *,size_t);
void free(void *);
void *memcpy(void *,const void *,size_t);
void *memmove(void *,const void *,size_t);
void *memset(void *,int,size_t);
int memcmp(const void *,const void *,size_t);
void *memchr(const void *,int,size_t);
size_t strlen(const char *);
int strcmp(const char *,const char *);
int strncmp(const char *,const char *,size_t);
char *strncpy(char *,const char *,size_t);
char *strncat(char *,const char *,size_t);
char *strchr(const char *,int);
char *strrchr(const char *,int);
long strtol(const char *,char **,int);
unsigned long strtoul(const char *,char **,int);
long atol(const char *);
int _stricmp(const char *,const char *);
int _strnicmp(const char *,const char *,size_t);
#define strcasecmp _stricmp
#define strncasecmp _strnicmp
int tolower(int);
int toupper(int);
int isxdigit(int);
int isalnum(int);

FILE *fopen(const char *,const char *);
int fclose(FILE *);
size_t fread(void *,size_t,size_t,FILE *);
size_t fwrite(const void *,size_t,size_t,FILE *);
int fflush(FILE *);
int ferror(FILE *);
int feof(FILE *);
char *fgets(char *,int,FILE *);
int fputc(int,FILE *);
int fprintf(FILE *,const char *,...);
int fscanf(FILE *,const char *,...);
int printf(const char *,...);
int fseek(FILE *,long,int);
long ftell(FILE *);
int snprintf(char *,size_t,const char *,...);
int vsnprintf(char *,size_t,const char *,va_list);
int sscanf(const char *,const char *,...);
int _vsnprintf(char *,size_t,const char *,va_list);

time_t time(time_t *);
struct tm *localtime(const time_t *);
struct tm *gmtime(const time_t *);
size_t strftime(char *,size_t,const char *,const struct tm *);
double difftime(time_t,time_t);

int remove(const char *);
int rename(const char *,const char *);
int _mkdir(const char *);
int _open(const char *,int,int);
int _write(int,const void *,unsigned int);
int _close(int);
int _fileno(FILE *);
int _chsize(int,long);
int *_errno(void);
#define errno (*_errno())
int stat(const char *,struct stat *);
long _findfirst(const char *, void *);
int _findnext(long, void *);
int _findclose(long);
DIR *opendir(const char *);
struct dirent *readdir(DIR *);
int closedir(DIR *);

DWORD WINAPI GetCurrentProcessId(void);
DWORD WINAPI GetFileAttributesA(const char *);
DWORD WINAPI GetModuleFileNameA(void *,char *,DWORD);
char *WINAPI GetCommandLineA(void);
BOOL WINAPI DeleteFileA(const char *);
BOOL WINAPI SetConsoleCtrlHandler(BOOL (WINAPI *)(DWORD),BOOL);
void WINAPI Sleep(DWORD);
void WINAPI ExitProcess(DWORD);

#endif
