import os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(here), 'exceptions'))
sys.dont_write_bytecode = True
from common import flat, invent

tool, work, options = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3:]
os.makedirs(work, exist_ok=True)
seed = next((int(o[7:]) for o in options if o.startswith('random=')), 0)
depth = next((int(o[6:]) for o in options if o.startswith('depth=')), 4)
which = next((o[7:] for o in options if o.startswith('source=')), 'unwind')
show = next((o[5:] for o in options if o.startswith('show=')), '')
clang = 'clang' in options
flags = [o for o in options if o != 'clang' and not o.startswith(('random=', 'source=', 'show=', 'depth='))] or ['-O2']
source = os.path.join(os.path.dirname(here), 'exceptions', which + '.cpp')
text = invent(source, seed, 24 if depth > 3 else 60, False, depth) if seed else open(source, encoding='utf-8').read()
text = re.sub(r'(?s)#ifdef _WIN32.*?#endif', '', text)
text = '\n'.join(l for l in text.splitlines() if '__try' not in l and '#include <windows.h>' not in l and '#pragma' not in l)
names = re.findall(r'(?m)^T (t_\w+)\(', text)
def path(n): return os.path.join(work, n)
open(path('subject.cpp'), 'w').write('#define __declspec(x) __attribute__((x))\n' + text)
def run(cmd): return subprocess.run(cmd, cwd=work, capture_output=True, text=True, errors='replace', timeout=100)
if clang:
    plain = re.sub(r'#include <\w+>', '', text)
    open(path('clang.cpp'), 'w').write('''#define __declspec(x) __attribute__((x))
namespace std { class exception { public: exception() noexcept {} virtual ~exception() noexcept; virtual const char* what() const noexcept; }; }
inline void* operator new(__SIZE_TYPE__, void* p) noexcept { return p; }
''' + plain)
    r = run([os.environ.get('CLANGXX', 'clang++'), '-target', 'x86_64-linux-gnu', '-w', '-fPIC', '-fexceptions', '-fcxx-exceptions', '-std=c++17', '-nostdinc', *flags, '-c', 'clang.cpp', '-o', 'clang.o'])
    if not r.returncode: r = run(['g++', '-shared', 'clang.o', '-o', 'subject.so'])
else: r = run(['g++', '-w', '-fPIC', '-shared', *flags, 'subject.cpp', '-o', 'subject.so'])
if r.returncode: sys.exit(r.stdout + r.stderr)
r = run([tool, 'subject.so', '--decompile-exports'])
open(path('raw.txt'), 'w').write(r.stdout + r.stderr)
funcs = {}
for f in re.split(r'(?m)^// args[^\n]*\n', r.stdout[r.stdout.index('// args'):])[1:]:
    m = re.search(r'\b(\w+)\(', f)
    if m: funcs[m.group(1)] = f
if show: print(funcs.get(show, 'no such function'))

def convert(rows):
    out, i = [], 0
    while i < len(rows):
        row = rows[i]
        if m := re.match(r'^(\s*)__wind$', row): out.append(m[1] + 'try'); i += 1; continue
        if m := re.match(r'^(\s*)__unwind$', row):
            end = next(k for k in range(i + 1, len(rows)) if rows[k] == m[1] + '}')
            out += [m[1] + 'catch (...)'] + convert(rows[i + 1:end]) + [m[1] + '  throw;', m[1] + '}']
            i = end + 1
            continue
        if m := re.match(r'^(\s*)catch \( (.*?)\s*(&|\*)?(v\d+) \)$', row):
            what = m[2] + (' *' if m[3] == '*' else ' &')
            out += [f'{m[1]}catch ( {what}r_ )', rows[i + 1], f'{m[1]}  *(void **)&{m[4]} = (void *){"" if m[3] == "*" else "&"}r_;']
            i += 2
            continue
        out.append(row.replace('__cxa_rethrow();', 'throw;'))
        i += 1
    return out

types = '\n'.join(l for l in text.splitlines() if l.startswith(('struct Error', 'struct Failure')))
head = f'''#include <exception>
#include <cstring>
#include <cstdint>
typedef unsigned char _BYTE; typedef unsigned short _WORD; typedef unsigned int _DWORD; typedef unsigned long long _QWORD;
#define __int64 long long
#define __int32 int
#define __int16 short
#define __int8 char
#define __fastcall
#define __cdecl
#define __stdcall
#define __thiscall
#define __noreturn
#define __declspec(x) __attribute__((x))
#define LOBYTE(x) (*(_BYTE *)&(x))
#define LOWORD(x) (*(_WORD *)&(x))
#define LODWORD(x) (*(_DWORD *)&(x))
#define LOQWORD(x) (*(_QWORD *)&(x))
#define HIDWORD(x) (*((_DWORD *)&(x) + 1))
#define align(n) aligned(n)
#define __readfsqword(x) 0ull
#define __readgsdword(x) 0u
#define __stack_chk_fail() __builtin_unreachable()
#define __stack_chk_fail_local() __builtin_unreachable()
extern unsigned char *g_delta; extern int *p_log, *p_total;
extern "C" {{ int x_note(int); int x_throw(int); int x_touch(int *); int x_open(int *, int); int x_close(int *); }}
#define g_log p_log
#define g_count (*p_total)
#define x_note(v) x_note((int)(v))
#define x_throw(v) x_throw((int)(v))
#define x_touch(p) x_touch((int *)(p))
#define x_open(p, v) x_open((int *)(p), (int)(v))
#define x_close(p) x_close((int *)(p))
{types}
'''
def build(n):
    body = '\n'.join(flat(convert(funcs[n].splitlines())))
    body = re.sub(r'operator delete\([^;]*, [^;]*\);', ';', body)
    more = ''
    for m in set(re.findall(r'\bsub_([0-9A-F]+)\(', body)): more += f'#define sub_{m}(...) ((__int64(*)(...))(g_delta + 0x{m}))(__VA_ARGS__)\n'
    if 'Note::' in body or 'Big::' in body:
        body = body.replace('Note::~Note(', 'NoteD(').replace('Note::Note(', 'NoteC(').replace('Big::~Big(', 'BigD(').replace('Big::Big(', 'BigC(')
        more += 'extern void *p_noteC, *p_noteD, *p_bigC, *p_bigD;\n#define NoteC(p, v) ((void (*)(void *, int))p_noteC)((void *)(p), (int)(v))\n#define NoteD(p) ((void (*)(void *))p_noteD)((void *)(p))\n#define BigC(p, v) ((void (*)(void *, int))p_bigC)((void *)(p), (int)(v))\n#define BigD(p) ((void (*)(void *))p_bigD)((void *)(p))\n'
    open(path(f'd_{n}.cpp'), 'w').write(head + more + 'extern "C" ' + body.replace(n + '(', 'D_' + n + '(', 1))
    r = run(['g++', '-c', '-O0', '-w', '-fpermissive', '-fno-stack-protector', *(['-m32'] if '-m32' in flags else []), f'd_{n}.cpp', '-o', f'd_{n}.o'])
    return n, next((l for l in r.stderr.splitlines() if 'error' in l), 'failed') if r.returncode else ''
with ThreadPoolExecutor(8) as pool: made = dict(pool.map(build, [n for n in names if n in funcs]))
for n, why in made.items():
    if why: print(f'  {n}: {why[-200:]}')
good = [n for n, why in made.items() if not why]
open(path('main.cpp'), 'w').write('''#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <link.h>
unsigned char* g_delta; int *p_log, *p_total; void *p_noteC, *p_noteD, *p_bigC, *p_bigD;
typedef long long (*Test)(int, int*);
extern "C" {''' + ''.join(f'void D_{n}(void);' for n in good) + '''}
struct { const char* name; void* f; } all[] = {''' + ', '.join(f'{{"{n}", (void*)D_{n}}}' for n in good) + '''};
static int one[4096], two[4096];
static int go(Test f, int a, int* p, int& out, int* log) {
    int threw = 0;
    *p_total = 0;
    try { out = (int)f(a, p); } catch (int) { threw = 1; out = 0; } catch (const char*) { threw = 2; out = 0; } catch (...) { threw = 3; out = 0; }
    memcpy(log, p_log, sizeof one);
    return threw << 16 | *p_total;
}
int main(int argc, char** argv) {
    void* lib = dlopen("./subject.so", RTLD_NOW | RTLD_GLOBAL);
    if (!lib) return puts(dlerror()), 9;
    p_log = (int*)dlsym(lib, "g_log"); p_total = (int*)dlsym(lib, "g_count");
    const auto find = [&](const char* a, const char* b) { void* p = dlsym(lib, a); return p ? p : dlsym(lib, b); };
    p_noteC = find("_ZN4NoteC1Ei", "_ZN4NoteC2Ei"); p_noteD = find("_ZN4NoteD1Ev", "_ZN4NoteD2Ev"); p_bigC = find("_ZN3BigC1Ei", "_ZN3BigC2Ei"); p_bigD = find("_ZN3BigD1Ev", "_ZN3BigD2Ev");
    g_delta = (unsigned char*)((link_map*)lib)->l_addr;
    int bad = 0;
    for (auto& t : all) {
        if (argc > 1 && strcmp(argv[1], t.name)) continue;
        for (int a = -2; a < 9; ++a) {
            int m1[8] = {5, 6, 7, 8, 9, 10, 11, 12}, m2[8], x = 0, y = 0;
            memcpy(m2, m1, sizeof m1);
            const int s1 = go((Test)dlsym(lib, t.name), a, m1, x, one), s2 = go((Test)t.f, a, m2, y, two), n = s1 & 0xFFFF;
            if (s1 == s2 && x == y && !memcmp(one, two, n * 4) && !memcmp(m1, m2, sizeof m1)) continue;
            printf("  %-10s WRONG for a = %d: returns %d, want %d; steps", t.name, a, y, x);
            for (int i = 0; i < (s2 & 0xFFFF) && i < 60; ++i) printf(" %d", two[i]);
            printf(", want");
            for (int i = 0; i < n && i < 60; ++i) printf(" %d", one[i]);
            puts((s1 ^ s2) >> 16 ? "; one of them lets it escape" : "");
            ++bad;
            break;
        }
    }
    return bad != 0;
}
''')
r = run(['g++', '-w', *(['-m32'] if '-m32' in flags else []), 'main.cpp', *[f'd_{n}.o' for n in good], './subject.so', '-ldl', '-o', 'check'])
if r.returncode: sys.exit(r.stdout + r.stderr)
def one(n):
    try: r = subprocess.run(['./check', n], cwd=work, capture_output=True, text=True, errors='replace', timeout=8)
    except subprocess.TimeoutExpired: return f'  {n:10} HANGS\n'
    return r.stdout + ('' if r.returncode in (0, 1) else f'  {n:10} CRASHES {r.returncode}\n')
with ThreadPoolExecutor(6) as pool: wrong = [t for t in pool.map(one, good) if t]
print(f'{" ".join(options)}: {len(names)} functions, {len(names) - len(good)} do not compile, {len(wrong)} wrong\n' + ''.join(wrong), end='')
sys.exit(len(good) != len(names) or bool(wrong))
