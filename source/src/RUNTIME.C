#include "WIN32_COMPAT.H"

int _fltused = 0;

void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d=(unsigned char*)dst; const unsigned char *s=(const unsigned char*)src;
    size_t i; for(i=0;i<n;i++) d[i]=s[i]; return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d=(unsigned char*)dst; const unsigned char *s=(const unsigned char*)src; size_t i;
    if(d==s || !n) return dst; if(d<s) for(i=0;i<n;i++) d[i]=s[i]; else for(i=n;i;i--) d[i-1]=s[i-1]; return dst;
}
void *memset(void *dst,int c,size_t n) { unsigned char*d=(unsigned char*)dst; size_t i; for(i=0;i<n;i++)d[i]=(unsigned char)c; return dst; }
int memcmp(const void*a,const void*b,size_t n) { const unsigned char*x=a,*y=b; size_t i; for(i=0;i<n;i++) if(x[i]!=y[i]) return x[i]<y[i]?-1:1; return 0; }

int vsnprintf(char *dst,size_t cap,const char *fmt,va_list ap) {
    int rc;
    if(!dst || cap==0) return -1;
    rc=_vsnprintf(dst,cap,fmt,ap);
    dst[cap-1]=0;
    if(rc<0) return (int)cap;
    return rc;
}
int snprintf(char *dst,size_t cap,const char *fmt,...) {
    int rc; va_list ap; va_start(ap,fmt); rc=vsnprintf(dst,cap,fmt,ap); va_end(ap); return rc;
}


extern int msvcrt_stat(const char *, struct stat *) __asm__("__stat");
int stat(const char *path, struct stat *st) { return msvcrt_stat(path, st); }
int isalnum(int c) {
    unsigned int u=(unsigned int)(unsigned char)c;
    return (u>='0'&&u<='9')||(u>='A'&&u<='Z')||(u>='a'&&u<='z');
}

typedef struct {
    unsigned int attrib;
    time_t time_create;
    time_t time_access;
    time_t time_write;
    unsigned long size;
    char name[260];
} SftFindData;

struct SFT_DIR {
    long handle;
    int first_pending;
    SftFindData find;
    struct dirent ent;
};

DIR *opendir(const char *path) {
    DIR *d; char pattern[520]; size_t n; int written;
    if(!path || !*path) return NULL;
    n=strlen(path);
    written=(n && (path[n-1]=='\\'||path[n-1]=='/')) ? snprintf(pattern,sizeof(pattern),"%s*",path) : snprintf(pattern,sizeof(pattern),"%s\\*",path);
    if(written<0 || (size_t)written>=sizeof(pattern)) return NULL;
    d=(DIR*)calloc(1,sizeof(*d)); if(!d) return NULL;
    d->handle=_findfirst(pattern,&d->find);
    if(d->handle==-1L) {
        DWORD attrs=GetFileAttributesA(path);
        if(attrs==INVALID_FILE_ATTRIBUTES || !(attrs&FILE_ATTRIBUTE_DIRECTORY)) { free(d); return NULL; }
        d->first_pending=0;
    } else d->first_pending=1;
    return d;
}
struct dirent *readdir(DIR *d) {
    if(!d || d->handle==-1L) return NULL;
    if(d->first_pending) d->first_pending=0; else if(_findnext(d->handle,&d->find)!=0) return NULL;
    strncpy(d->ent.d_name,d->find.name,sizeof(d->ent.d_name)-1); d->ent.d_name[sizeof(d->ent.d_name)-1]=0; return &d->ent;
}
int closedir(DIR *d) { int rc; if(!d)return -1; rc=(d->handle==-1L)?0:_findclose(d->handle); free(d); return rc; }

/* Minimal raw-DEFLATE decoder for ZIP method 8. It supports stored, fixed,
 * and dynamic Huffman blocks and writes only into the caller-provided buffer. */
typedef struct { const unsigned char *src; size_t len,pos; unsigned long bitbuf; int bits; } BitReader;
typedef struct { unsigned short count[16]; unsigned short symbol[288]; } Huffman;

static int br_need(BitReader*b,int n) {
    while(b->bits<n) { if(b->pos>=b->len) return 0; b->bitbuf|=((unsigned long)b->src[b->pos++])<<b->bits; b->bits+=8; }
    return 1;
}
static int br_bits(BitReader*b,int n,unsigned *out) {
    unsigned long mask; if(!br_need(b,n)) return 0; mask=n==32?0xffffffffUL:((1UL<<n)-1UL); *out=(unsigned)(b->bitbuf&mask); b->bitbuf>>=n; b->bits-=n; return 1;
}
static void br_align(BitReader*b) { int drop=b->bits&7; b->bitbuf>>=drop; b->bits-=drop; }

static int huff_build(Huffman*h,const unsigned char*lengths,int n) {
    unsigned short offs[16]; int i; unsigned left=1;
    memset(h,0,sizeof(*h));
    for(i=0;i<n;i++) { if(lengths[i]>15) return 0; h->count[lengths[i]]++; }
    if(h->count[0]==(unsigned short)n) return 1;
    for(i=1;i<=15;i++) { left<<=1; if(left<h->count[i]) return 0; left-=h->count[i]; }
    offs[1]=0; for(i=1;i<15;i++) offs[i+1]=(unsigned short)(offs[i]+h->count[i]);
    for(i=0;i<n;i++) if(lengths[i]) h->symbol[offs[lengths[i]]++]=(unsigned short)i;
    return 1;
}
static int huff_decode(BitReader*b,const Huffman*h,int*out) {
    unsigned code=0,first=0,index=0,count,bit; int len;
    for(len=1;len<=15;len++) {
        if(!br_bits(b,1,&bit)) return 0;
        code|=bit;
        count=h->count[len];
        if(code-first<count) { *out=h->symbol[index+(code-first)]; return 1; }
        index+=count; first+=count; first<<=1; code<<=1;
    }
    return 0;
}

static const unsigned short lenbase[29]={3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
static const unsigned char lenextra[29]={0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
static const unsigned short distbase[30]={1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
static const unsigned char distextra[30]={0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};

static int inflate_codes(BitReader*b,const Huffman*lit,const Huffman*dist,unsigned char*out,size_t cap,size_t*op) {
    for(;;) {
        int sym,dsym; unsigned x; size_t length,distance,i;
        if(!huff_decode(b,lit,&sym)) return 0;
        if(sym<256) { if(*op>=cap) return 0; out[(*op)++]=(unsigned char)sym; continue; }
        if(sym==256) return 1;
        if(sym<257 || sym>285) return 0;
        sym-=257; length=lenbase[sym]; if(lenextra[sym]) { if(!br_bits(b,lenextra[sym],&x))return 0; length+=x; }
        if(!huff_decode(b,dist,&dsym) || dsym<0 || dsym>29) return 0;
        distance=distbase[dsym]; if(distextra[dsym]) { if(!br_bits(b,distextra[dsym],&x))return 0; distance+=x; }
        if(distance==0 || distance>*op || length>cap-*op) return 0;
        for(i=0;i<length;i++) { out[*op]=out[*op-distance]; (*op)++; }
    }
}

static int fixed_tables(Huffman*lit,Huffman*dist) {
    unsigned char ll[288],dd[32]; int i;
    for(i=0;i<=143;i++) ll[i]=8;
    for(;i<=255;i++) ll[i]=9;
    for(;i<=279;i++) ll[i]=7;
    for(;i<288;i++) ll[i]=8;
    for(i=0;i<32;i++) dd[i]=5;
    return huff_build(lit,ll,288)&&huff_build(dist,dd,32);
}

static int dynamic_tables(BitReader*b,Huffman*lit,Huffman*dist) {
    static const unsigned char order[19]={16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    unsigned hlit,hdist,hclen,x; unsigned char cl[19],lens[320]; Huffman ch; int i,sym; unsigned total,pos=0;
    memset(cl,0,sizeof(cl)); memset(lens,0,sizeof(lens));
    if(!br_bits(b,5,&hlit)||!br_bits(b,5,&hdist)||!br_bits(b,4,&hclen))return 0;
    hlit+=257; hdist+=1; hclen+=4; if(hlit>286||hdist>32)return 0;
    for(i=0;i<(int)hclen;i++){ if(!br_bits(b,3,&x))return 0; cl[order[i]]=(unsigned char)x; }
    if(!huff_build(&ch,cl,19)) return 0;
    total=hlit+hdist;
    while(pos<total) {
        if(!huff_decode(b,&ch,&sym))return 0;
        if(sym<=15) lens[pos++]=(unsigned char)sym;
        else if(sym==16) { unsigned rep; unsigned char prev; if(pos==0||!br_bits(b,2,&rep))return 0; rep+=3; prev=lens[pos-1]; if(rep>total-pos)return 0; while(rep--)lens[pos++]=prev; }
        else if(sym==17) { unsigned rep; if(!br_bits(b,3,&rep))return 0; rep+=3; if(rep>total-pos)return 0; while(rep--)lens[pos++]=0; }
        else if(sym==18) { unsigned rep; if(!br_bits(b,7,&rep))return 0; rep+=11; if(rep>total-pos)return 0; while(rep--)lens[pos++]=0; }
        else return 0;
    }
    return huff_build(lit,lens,(int)hlit)&&huff_build(dist,lens+hlit,(int)hdist);
}

static int sft_inflate_raw(const unsigned char*src,size_t slen,unsigned char*out,size_t cap,size_t*written) {
    BitReader b; size_t op=0; unsigned final=0,type;
    memset(&b,0,sizeof(b)); b.src=src; b.len=slen;
    while(!final) {
        Huffman lit,dist;
        if(!br_bits(&b,1,&final)||!br_bits(&b,2,&type))return 0;
        if(type==0) {
            unsigned n,nn; br_align(&b);
            if(!br_bits(&b,16,&n)||!br_bits(&b,16,&nn)||((n^0xffffu)&0xffffu)!=(nn&0xffffu))return 0;
            if(n>cap-op) return 0;
            while(n--) {
                unsigned c;
                if(!br_bits(&b,8,&c)) return 0;
                out[op++]=(unsigned char)c;
            }
        } else if(type==1) {
            if(!fixed_tables(&lit,&dist)||!inflate_codes(&b,&lit,&dist,out,cap,&op))return 0;
        } else if(type==2) {
            if(!dynamic_tables(&b,&lit,&dist)||!inflate_codes(&b,&lit,&dist,out,cap,&op))return 0;
        } else return 0;
    }
    *written=op; return 1;
}

int sft_inflate_init2(z_stream*z,int bits) { if(!z||bits!=-15)return Z_STREAM_ERROR; z->state=(void*)1; z->total_in=z->total_out=0; return Z_OK; }
int inflate(z_stream*z,int flush) {
    size_t written=0; (void)flush;
    if(!z||z->state!=(void*)1||!z->next_in||!z->next_out)return Z_STREAM_ERROR;
    if(!sft_inflate_raw(z->next_in,z->avail_in,z->next_out,z->avail_out,&written))return Z_DATA_ERROR;
    z->total_in=z->avail_in; z->total_out=(uLong)written; z->next_in+=z->avail_in; z->avail_in=0; z->next_out+=written; z->avail_out-=(uInt)written; return Z_STREAM_END;
}
int inflateEnd(z_stream*z) { if(!z)return Z_STREAM_ERROR; z->state=NULL; return Z_OK; }

uLong crc32(uLong crc,const Bytef*buf,uInt len) {
    uLong c=crc^0xffffffffUL; uInt i; int k;
    if(!buf)return 0;
    for(i=0;i<len;i++){ c^=buf[i]; for(k=0;k<8;k++) c=(c>>1)^((c&1)?0xedb88320UL:0); }
    return c^0xffffffffUL;
}

static int parse_command_line(char *cmd,char **argv,int maxargs) {
    int argc=0; char *p=cmd;
    while(*p && argc<maxargs) {
        char *out; int quoted=0,slashes;
        while(*p==' '||*p=='\t')p++;
        if(!*p)break;
        argv[argc++]=out=p;
        while(*p) {
            slashes=0;
            while(*p=='\\'){slashes++;p++;}
            if(*p=='"') {
                int i;
                for(i=0;i<slashes/2;i++)*out++='\\';
                if(slashes&1){*out++='"';p++;}
                else {quoted=!quoted;p++;}
            } else {
                while(slashes--)*out++='\\';
                if(!*p)break;
                if(!quoted&&(*p==' '||*p=='\t')) {
                    /* Advance past the delimiter before writing the NUL.  When
                     * no quote/backslash compaction occurred, p == out; writing
                     * the NUL first would erase the delimiter and stop parsing
                     * after argv[0]. */
                    p++;
                    break;
                }
                *out++=*p++;
            }
        }
        *out=0;
        while(*p==' '||*p=='\t')p++;
    }
    return argc;
}

extern int main(int,char**);
void mainCRTStartup(void) {
    static char buf[32768]; static char *argv[128]; const char *src=GetCommandLineA(); size_t n=0; int argc,rc;
    while(src[n] && n<sizeof(buf)-1){buf[n]=src[n];n++;} buf[n]=0;
    argc=parse_command_line(buf,argv,127); argv[argc]=NULL; rc=main(argc,argv); fflush(NULL); ExitProcess((DWORD)rc);
}
