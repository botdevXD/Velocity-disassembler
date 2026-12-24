#include "string.h"
#include <stdarg.h>
#include <elf.h>
#define SEEN __attribute__((used))
typedef unsigned char u8;
typedef unsigned int u32;
static long sys(long n, long a, long b, long c, long d, long e) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "b"(a), "c"(b), "d"(c), "S"(d), "D"(e) : "memory");
    return r;
}
SEEN void* memcpy(void* to, const void* from, size_t n) { u8* a = to; const u8* b = from; while (n--) *a++ = *b++; return to; }
SEEN void* memmove(void* to, const void* from, size_t n) { u8* a = to; const u8* b = from; if (a < b) while (n--) *a++ = *b++; else while (n--) a[n] = b[n]; return to; }
SEEN void* memset(void* to, int v, size_t n) { u8* a = to; while (n--) *a++ = (u8)v; return to; }
SEEN int memcmp(const void* x, const void* y, size_t n) { const u8 *a = x, *b = y; for (; n--; ++a, ++b) if (*a != *b) return *a - *b; return 0; }
SEEN size_t strlen(const char* s) { size_t n = 0; while (s[n]) ++n; return n; }
SEEN char* strcpy(char* to, const char* s) { char* a = to; while ((*a++ = *s++)) ; return to; }
SEEN int strcmp(const char* a, const char* b) { while (*a && *a == *b) { ++a; ++b; } return (u8)*a - (u8)*b; }
SEEN int strncmp(const char* a, const char* b, size_t n) { while (n && *a && *a == *b) { ++a; ++b; --n; } return n ? (u8)*a - (u8)*b : 0; }
static char g_line[1024];
static int g_used;
static void put(char c) { if (g_used < (int)sizeof g_line) g_line[g_used++] = c; }
static void number(long long v) {
    char t[24];
    int n = 0;
    unsigned long long u = v < 0 ? 0ull - (unsigned long long)v : (unsigned long long)v;
    if (v < 0) put('-');
    do t[n++] = (char)('0' + u % 10); while (u /= 10);
    while (n) put(t[--n]);
}
SEEN int printf(const char* f, ...) {
    va_list a;
    va_start(a, f);
    g_used = 0;
    for (; *f; ++f) {
        if (*f != '%') { put(*f); continue; }
        int wide = 0;
        for (++f; *f == '-' || *f == '.' || (*f >= '0' && *f <= '9'); ++f) if (*f >= '0' && *f <= '9') wide = wide * 10 + *f - '0';
        if (*f == 's') { const char* s = va_arg(a, const char*); int n = 0; for (; *s; ++n) put(*s++); for (; n < wide; ++n) put(' '); }
        else if (*f == 'd') number(va_arg(a, int));
        else if (*f == 'g') { double d = va_arg(a, double); if (d != d) { put('n'); put('a'); put('n'); } else { number((long long)d); put('.'); number((long long)((d - (long long)d) * (d < 0 ? -1e6 : 1e6))); } }
    }
    va_end(a);
    sys(4, 1, (long)g_line, g_used, 0, 0);
    return g_used;
}
SEEN void __stack_chk_fail(void) { printf("stack smashed\n"); sys(1, 77, 0, 0, 0, 0); for (;;) ; }
SEEN void __stack_chk_fail_local(void) { __stack_chk_fail(); }
struct Module { u8* base; };
static struct Module g_module;
static const Elf32_Sym* g_syms;
static const char* g_names;
static u32 g_count;
static const struct { const char* name; void* at; } kOwn[] = {{"memcpy", memcpy}, {"memmove", memmove}, {"memset", memset}, {"memcmp", memcmp}, {"strlen", strlen}, {"strcpy", strcpy}, {"strcmp", strcmp}, {"strncmp", strncmp}, {"__stack_chk_fail", __stack_chk_fail}};
SEEN void* findSymbol(struct Module* m, const char* name) {
    for (u32 i = 1; i < g_count; ++i) if (g_syms[i].st_shndx && !strcmp(g_names + g_syms[i].st_name, name)) return m->base + g_syms[i].st_value;
    return 0;
}
static u32 resolve(u32 i) {
    if (g_syms[i].st_shndx) return (u32)g_module.base + g_syms[i].st_value;
    for (u32 k = 0; k < sizeof kOwn / sizeof *kOwn; ++k) if (!strcmp(kOwn[k].name, g_names + g_syms[i].st_name)) return (u32)kOwn[k].at;
    return 0;
}
static u8 g_file[1 << 20];
SEEN struct Module* openLibrary(const char* path) {
    const long fd = sys(5, (long)path, 0, 0, 0, 0);
    int size = 0;
    for (long n; fd >= 0 && (n = sys(3, fd, (long)g_file + size, sizeof g_file - (size_t)size, 0, 0)) > 0;) size += (int)n;
    const Elf32_Ehdr* h = (const Elf32_Ehdr*)g_file;
    const Elf32_Phdr* p = (const Elf32_Phdr*)(g_file + h->e_phoff);
    static long map[6];
    map[1] = 1 << 20; map[2] = 7; map[3] = 0x22; map[4] = -1;
    if (size < 52) return 0;
    u8* base = g_module.base = (u8*)sys(90, (long)map, 0, 0, 0, 0);
    const Elf32_Dyn* d = 0;
    for (int i = 0; i < h->e_phnum; ++i) {
        if (p[i].p_type == PT_LOAD) memcpy(base + p[i].p_vaddr, g_file + p[i].p_offset, p[i].p_filesz);
        if (p[i].p_type == PT_DYNAMIC) d = (const Elf32_Dyn*)(base + p[i].p_vaddr);
    }
    u32 rel[2] = {0}, bytes[2] = {0};
    for (; d->d_tag; ++d) {
        if (d->d_tag == DT_SYMTAB) g_syms = (const Elf32_Sym*)(base + d->d_un.d_ptr);
        if (d->d_tag == DT_STRTAB) g_names = (const char*)base + d->d_un.d_ptr;
        if (d->d_tag == DT_HASH) g_count = ((const u32*)(base + d->d_un.d_ptr))[1];
        if (d->d_tag == DT_REL) rel[0] = d->d_un.d_ptr;
        if (d->d_tag == DT_RELSZ) bytes[0] = d->d_un.d_val;
        if (d->d_tag == DT_JMPREL) rel[1] = d->d_un.d_ptr;
        if (d->d_tag == DT_PLTRELSZ) bytes[1] = d->d_un.d_val;
    }
    for (int k = 0; k < 2; ++k)
        for (const Elf32_Rel* r = (const Elf32_Rel*)(base + rel[k]); rel[k] && (u8*)r < base + rel[k] + bytes[k]; ++r) {
            u32* at = (u32*)(base + r->r_offset);
            const u32 kind = ELF32_R_TYPE(r->r_info), to = ELF32_R_SYM(r->r_info);
            if (kind == R_386_RELATIVE) *at += (u32)base;
            else if (kind == R_386_GLOB_DAT || kind == R_386_JMP_SLOT) *at = resolve(to);
            else if (kind == R_386_32) *at += resolve(to);
            else if (kind == R_386_PC32) *at += resolve(to) - (u32)at;
        }
    return &g_module;
}
void* g_jump[5];
static void onFault(int n) { (void)n; __builtin_longjmp(g_jump, 1); }
__asm__("restore: mov $173, %eax\n int $0x80\n");
extern void restore(void);
extern int main(int, char**);
static u8 g_stack[65536];
static u32 g_thread[16];
SEEN void begin(int* sp) {
    struct { u32 number, base, limit, flags; } t = {(u32)-1, (u32)g_thread, 0xFFFFF, 0x51};
    g_thread[5] = 0x1234AB00;
    if (!sys(243, (long)&t, 0, 0, 0, 0)) __asm__ volatile("mov %0, %%gs" : : "r"(t.number * 8 + 3));
    struct { void* at; int flags; u32 size; } s = {g_stack, 0, sizeof g_stack};
    sys(186, (long)&s, 0, 0, 0, 0);
    struct { void (*act)(int); u32 flags; void (*back)(void); u32 mask[2]; } a = {onFault, 0x4C000000, restore, {0, 0}};
    static const int kinds[] = {4, 6, 7, 8, 11};
    for (int i = 0; i < 5; ++i) sys(174, kinds[i], (long)&a, 0, 8, 0);
    sys(1, main(*sp, (char**)(sp + 1)), 0, 0, 0, 0);
}
__asm__(".globl _start\n_start: mov %esp, %eax\n and $-16, %esp\n sub $12, %esp\n push %eax\n call begin\n");
