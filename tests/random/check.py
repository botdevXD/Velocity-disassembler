import json, os, re, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
here = os.path.dirname(os.path.abspath(__file__))
tests = sys.argv[1]
root = sys.argv[2]
elf = os.path.join(tests, 'elf')
gccinc = subprocess.run(['gcc', '-print-file-name=include'], capture_output=True, text=True).stdout.strip()
KIND = {'byte': 'char', 'unk': '_BYTE', 'word': '__int16', 'dword': 'int', 'qword': '__int64', 'off': '__int64', 'xmmword': '_OWORD', 'flt': 'float', 'dbl': 'double', 'stru': '_BYTE'}
PT = {'S*': 'S*', 'B*': 'Bp', 'I*': 'Ip', 'D*': 'Dp', 'H*': 'Hp', 'F*': 'Fp'}


def image(path):
    d = open(path, 'rb').read()
    wide = d[4] == 2
    off, n, sz = (struct.unpack_from('<Q', d, 32)[0], struct.unpack_from('<H', d, 56)[0], 56) if wide else (struct.unpack_from('<I', d, 28)[0], struct.unpack_from('<H', d, 44)[0], 32)
    parts = []
    for i in range(n):
        if wide: ty, fl, o, va, pa, fs, ms = struct.unpack_from('<IIQQQQQ', d, off + i * sz)
        else: ty, o, va, pa, fs, ms = struct.unpack_from('<IIIIII', d, off + i * sz)
        if ty == 1: parts.append((va, d[o:o + fs], ms))
    img = bytearray(max(v + m for v, _, m in parts) + 4096)
    for v, b, m in parts: img[v:v + len(b)] = b
    return bytes(img)


def exports(path):
    r = subprocess.run(['nm', '-D', path], capture_output=True, text=True).stdout
    return {l.split()[2]: int(l.split()[0], 16) for l in r.split('\n') if len(l.split()) == 3}


RT64 = '''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <fcntl.h>
static void say(const char* s, int k, int r) { char t[64]; int n = snprintf(t, sizeof t, "%s %d %d\\n", s, k, r); if (write(1, t, n)) {} }
static void load(const char* p, unsigned long long at, unsigned long n) { int f = open(p, O_RDONLY); char* m = mmap((void*)at, n, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, f, 0); if (m != (char*)at) { say("NOMAP", 0, 0); _exit(1); } close(f); }
static void each(int k, void (*f)(void)) { int st = 0; int p = fork(); if (!p) { alarm(3); f(); _exit(0); } waitpid(p, &st, 0); if (st & 127) say("CRASH", k, st & 127); }
#define START int main(void)
#define END return 0;
'''
RT32 = '''#include <string.h>
static long sys(long n, long a, long b, long c, long d, long e) { long r; __asm__ volatile("int $0x80" : "=a"(r) : "0"(n), "b"(a), "c"(b), "d"(c), "S"(d), "D"(e) : "memory"); return r; }
void* memcpy(void* to, const void* from, size_t n) { unsigned char* a = to; const unsigned char* b = from; while (n--) *a++ = *b++; return to; }
void* memmove(void* to, const void* from, size_t n) { unsigned char* a = to; const unsigned char* b = from; if (a < b) while (n--) *a++ = *b++; else while (n--) a[n] = b[n]; return to; }
void* memset(void* to, int v, size_t n) { unsigned char* a = to; while (n--) *a++ = (unsigned char)v; return to; }
int memcmp(const void* x, const void* y, size_t n) { const unsigned char *a = x, *b = y; for (; n--; ++a, ++b) if (*a != *b) return *a - *b; return 0; }
static void say(const char* s, int k, int r) { char t[64]; int n = 0; while (*s) t[n++] = *s++; for (int i = 0; i < 2; ++i) { int v = i ? r : k, m = 0; char d[12]; t[n++] = ' '; do d[m++] = '0' + v % 10; while (v /= 10); while (m) t[n++] = d[--m]; } t[n++] = '\\n'; sys(4, 1, (long)t, n, 0, 0); }
static void load(const char* p, unsigned long long at, unsigned long n) { long f = sys(5, (long)p, 0, 0, 0, 0); long a[6] = {(long)at, (long)n, 7, 0x12, f, 0}; if (sys(90, (long)a, 0, 0, 0, 0) != (long)at) { say("NOMAP", 0, 0); sys(1, 1, 0, 0, 0, 0); } }
static void each(int k, void (*f)(void)) { int st = 0; long p = sys(2, 0, 0, 0, 0, 0); if (!p) { sys(27, 3, 0, 0, 0, 0); f(); sys(1, 0, 0, 0, 0, 0); } sys(7, p, (long)&st, 0, 0, 0); if (st & 127) say("CRASH", k, st & 127); }
#define START __attribute__((force_align_arg_pointer)) void _start(void)
#define END sys(1, 0, 0, 0, 0, 0);
'''
EXTRA32 = '#undef sqrt\n#undef fabs\n#define fabsf __builtin_fabsf\n#define fabs __builtin_fabs\n#define sqrtf __builtin_sqrtf\n#define sqrt __builtin_sqrt\n'
COMMON = '''
static const long long IV[] = {0, 1, -1, 2, 3, 7, 10, 31, 97, 100, 127, 128, 255, 256, -5, 1000, 32767, -32768, 65535, 70000, 0x7FFFFFFF, -0x80000000LL, 0x80000000LL, 0xFFFFFFFFLL, 0x123456789ABCLL, -0x123456789ABCLL, 0x7FFFFFFFFFFFFFFFLL, 0x8000000000000001LL, 5, 11, 41, 81};
static double RV[16];
static unsigned g_r;
static unsigned rnd(void) { g_r = g_r * 1664525u + 1013904223u; return g_r >> 8; }
static long long rint_(void) { unsigned x = rnd(); if (x % 4) return IV[(x >> 4) % 32]; return x % 8 ? (long long)(int)(rnd() << 9 ^ rnd()) : ((long long)rnd() << 40) ^ ((long long)rnd() << 18) ^ rnd(); }
static double rreal(void) { unsigned x = rnd(); if (x % 3) return RV[(x >> 4) % 16]; return (double)(int)(rnd() % 20000 - 10000) / 16.0; }
typedef struct { S s; u8 b[64]; i32 i[16]; f64 d[8]; i16 h[32]; f32 f[16]; } Mem;
static Mem M0, M1, M2;
static void fill(void) {
  u8* p = (u8*)&M0; for (unsigned k = 0; k < sizeof M0; ++k) p[k] = (u8)rnd();
  M0.s.a = (i32)rint_(); M0.s.b = (u32)rint_(); M0.s.c = rint_(); M0.s.d = rreal(); M0.s.e = (f32)rreal(); M0.s.f = (i16)rint_(); M0.s.g = (u8)rint_(); M0.s.h = (i8)rint_();
  for (int k = 0; k < 6; ++k) M0.s.arr[k] = (i32)rint_(); for (int k = 0; k < 4; ++k) M0.s.v[k] = (f32)rreal(); for (int k = 0; k < 2; ++k) M0.s.m[k] = rreal();
  for (int k = 0; k < 16; ++k) M0.i[k] = (i32)rint_(); for (int k = 0; k < 8; ++k) M0.d[k] = rreal(); for (int k = 0; k < 32; ++k) M0.h[k] = (i16)rint_(); for (int k = 0; k < 16; ++k) M0.f[k] = (f32)rreal();
  memcpy(&M1, &M0, sizeof M0); memcpy(&M2, &M0, sizeof M0);
}
static int g_round;
static int near_(f64 a, f64 b) { f64 d = a > b ? a - b : b - a, x = a < 0 ? -a : a, y = b < 0 ? -b : b; if (x < y) x = y; if (a == a && b == b && x < 1e308 && d <= x * 1e-6) { g_round = 1; return 1; } if ((x < 1.5e-45 || y < 1e-37) && x < 1e-37) { g_round = 1; return 1; } return 0; }
static int sf(const f32* a, const f32* b, int n) { for (; n--; ++a, ++b) if (memcmp(a, b, 4) && !(*a != *a && *b != *b) && !near_(*a, *b)) return 1; return 0; }
static int sd(const f64* a, const f64* b, int n) { for (; n--; ++a, ++b) if (memcmp(a, b, 8) && !(*a != *a && *b != *b) && !near_(*a, *b)) return 1; return 0; }
static int differs(void) {
  if (sd(&M1.s.d, &M2.s.d, 1) || sf(&M1.s.e, &M2.s.e, 1) || sf(M1.s.v, M2.s.v, 4) || sd(M1.s.m, M2.s.m, 2) || sd(M1.d, M2.d, 8) || sf(M1.f, M2.f, 16)) return 1;
  M1.s.d = M2.s.d; M1.s.e = M2.s.e; memcpy(M1.s.v, M2.s.v, sizeof M1.s.v); memcpy(M1.s.m, M2.s.m, sizeof M1.s.m); memcpy(M1.d, M2.d, sizeof M1.d); memcpy(M1.f, M2.f, sizeof M1.f);
  return memcmp(&M1, &M2, sizeof M1) != 0;
}
#define SAMEI(x, y) (x == y)
#define SAMEF(x, y) (x == y || (x != x && y != y) || near_(x, y))
'''


RPROTO = '#define TO128(x) ({ __typeof__(x) t_ = (x); __m128i r_ = _mm_setzero_si128(); memcpy(&r_, &t_, sizeof t_ < 16 ? sizeof t_ : 16); r_; })\n' + open(here + '/rt.h').read() + '#define fmin(a, b) ((a) < (b) ? (a) : (b))\n#define fmax(a, b) ((a) > (b) ? (a) : (b))\n#define fminf fmin\n#define fmaxf fmax\n'


def tidy(f):
    for v in re.findall(r'_OWORD \*(\w+)', f): f = re.sub(r'(?m)^(\s+)(\*%s|%s\[[^\]\n]+\]) = 0;' % (v, v), r'\1\2 = _mm_setzero_si128();', f)
    for v in re.findall(r'(?m)^  __int128 (\w+);', f): f = re.sub(r'(?m)^(\s+)%s = ([^;\n]+);' % v, r'\1%s = TO128(\2);' % v, f)
    f = re.sub(r'(<<|>>) \(([^;\n]{1,80}?) % (2|4|8|16|32|64)\)', r'\1 OPAQUE(\2 % \3)', f)
    f = re.sub(r'(\(__int64\)|\(unsigned __int64\))(\w+) (<<|>>) \2\b', r'\1\2 \3 (\2 & 63)', f)
    f = re.sub(r'\b(\w+) (<<|>>) \1\b', r'\1 \2 (\1 & (sizeof(+\1) * 8 - 1))', f)
    f = re.sub(r'\((\w[\w *]*) \(__fastcall ', r'(\1 (FASTCALL ', f)
    f = re.sub(r'\b__(?:thiscall|fastcall|stdcall|cdecl|usercall|noreturn)\b ?', '', f)
    f = re.sub(r'@<\w+(?::\w+)?>', '', f).replace('(__m128i)0LL', '_mm_setzero_si128()').replace('(__m128)0LL', '_mm_setzero_ps()').replace('(__m128d)0LL', '_mm_setzero_pd()')
    f = re.sub(r'\((__m128[di]?)\)(xmmword_\w+)', r'*(\1_u *)&\2', f)
    f = re.sub(r'\((__m128[di]?) \*\)', r'(\1_u *)', f)
    for t, v in re.findall(r'(?m)^  (__m128[di]?|__int128) (\w+);(?: //.*)?$', f):
        zero = {'__m128': '_mm_setzero_ps()', '__m128d': '_mm_setzero_pd()'}.get(t, '_mm_setzero_si128()')
        f = re.sub(r'\b%s = 0(LL)?;' % v, f'{v} = {zero};', f)
    return re.sub(r'(?m)^(\s+\*?\(?\(_OWORD \*\)[^=\n]*|\s+\*\(_OWORD \*\)[^=\n]*) = 0;', r'\1 = _mm_setzero_si128();', f)


def head(f): return re.search(r'(?m)^(?!//)(.*\))$', f).group(1)


def one(d):
    meta = json.load(open(os.path.join(d, 'meta.json')))
    narrow = meta['narrow']
    work = d + '/check'
    os.makedirs(work, exist_ok=True)
    out = open(os.path.join(d, 'out.txt'), errors='replace').read()
    if 'image base' not in out or not os.path.exists(os.path.join(d, meta['file'])): return d, {'*': ('NOBUILD', '')}, {}
    base = int(re.findall(r'image base\s*: 0x([0-9A-F]+)', out)[-1], 16)
    if meta.get('base'): base = meta['base']
    text = out[out.index('// args'):] if '// args' in out else ''
    raw = {}
    for f in re.split(r'(?m)^// args[^\n]*\n', text)[1:]:
        m = re.search(r'\b(\w+)\(', f)
        if m: raw[m.group(1)] = f.strip() + '\n'
    sig = {n: (r, a) for n, r, a in meta['fns']}
    where = exports(os.path.join(d, meta['file'])) if os.path.exists(os.path.join(d, meta['file'])) else {}
    shown = {where.get(n) for n in raw}
    res = {n: ('ALIAS' if where.get(n) in shown else 'MISSING', '') for n in sig if n not in raw}
    funcs = {n: tidy(f) for n, f in raw.items() if n in sig}
    if not narrow:
        for n, f in funcs.items():
            h = head(f)
            new, sets = h, ''
            for k, v in re.findall(r'(__m128[di]?) a(\d+)(?=[,)])', h):
                r = sig[n][1][int(v) - 1] if int(v) <= len(sig[n][1]) else 'f64'
                new = new.replace(f'{k} a{v}', f'{"float" if r == "f32" else "double"} a{v}_', 1)
                sets += f'  {k} a{v} = {{0}}; memcpy(&a{v}, &a{v}_, sizeof a{v}_);\n'
            if sets: funcs[n] = f.replace(h, new, 1).replace('\n{\n', '\n{\n' + sets, 1)
    glob = {}
    for f in funcs.values():
        for k, va, arr in re.findall(r'\b(byte|word|dword|qword|xmmword|unk|off|flt|dbl|stru)_([0-9A-F]+)\b(\[)?', f): glob[k, int(va, 16)] = glob.get((k, int(va, 16)), False) or bool(arr)
    defs = f'#include "{tests}/roundtrip/defs.h"\n#undef __int128\n' + RPROTO.replace('#define fmin', '#define __int128 __m128i\n#define fmin', 1) + ''.join(f'#define {k}_{va:X} (*({KIND[k]}{"(*)[4096]" if arr else "*"})(0x{va:X}ULL))\n' for (k, va), arr in sorted(glob.items(), key=lambda x: x[0][1]))
    ex = exports(os.path.join(d, meta['file']))
    for g, t in {'g_i': 'int', 'g_u': 'int', 'g_q': '__int64', 'g_d': '__int64', 'g_f': 'int', 'g_c': 'char', 'g_h': '__int16', 'g_arr': 'int', 'g_bytes': 'char', 'g_reals': '__int64'}.items():
        if g in ex:
            used = '\n'.join(funcs.values())
            arr = g in ('g_arr', 'g_bytes', 'g_reals') or bool(re.search(r'\b%s\[' % g, used))
            if arr: glob[g, None] = True
            defs += f'#define {g} (*({t}{"(*)[4096]" if arr else "*"})(0x{base + ex[g]:X}ULL))\n'
    if narrow: defs = defs.replace('defs.h"\n', 'defs.h"\n' + EXTRA32, 1)
    if narrow: defs = defs.replace('ULL))', 'UL))')
    free = ['-m32', '-fno-pic', '-fno-stack-protector', '-mfpmath=sse', '-ffreestanding', '-nostdinc', '-I', elf + '/linux32', '-isystem', gccinc] if narrow else ['-fno-pic']
    opts = [*free, '-fno-math-errno', '-O0', '-w', '-fpermissive', '-fno-strict-aliasing', '-fwrapv', '-ffp-contract=off', '-flax-vector-conversions', '-msse4.2', '-mavx2', '-mbmi', '-mbmi2', '-mlzcnt', '-mpopcnt', '-I', elf + '/linux', '-Werror=implicit-function-declaration', '-fmax-errors=0']
    def run(*c): return subprocess.run(c, cwd=work, capture_output=True, text=True, errors='replace', timeout=100, env={**os.environ, 'LC_ALL': 'C'})
    run('gcc', *opts, '-c', here + '/rt.c', '-o', 'rt.o')
    meta['glob'] = glob
    return finish(d, meta, sig, funcs, res, raw, defs, opts, free, run, work, base, narrow, None)


def finish(d, meta, sig, funcs, res, raw, defs, opts, free, run, work, base, narrow, known):
    good = dict(funcs)
    for _ in range(6):
        while True:
            lost = [n for n, f in good.items() if any(m in sig and m not in good for m in re.findall(r'\b(\w+)\(', f))]
            if not lost: break
            for n in lost: good.pop(n); res.setdefault(n, ('CALLEE', ''))
        src, lines, at = [defs], [], defs.count('\n')
        for n, f in good.items():
            h = head(f)
            own = re.sub(r'\b%s\(' % n, f'D_{n}(', h)
            more = re.sub(r'\)$', ', ...)', re.sub(r'\b%s\(' % n, f'V_{n}(', h)) if not h.endswith('(void)') else re.sub(r'\b%s\(void\)' % n, f'V_{n}(...)', h)
            src.append(own + ';\n' + more + f' __asm__("D_{n}");\n')
            at += 2
        for n, f in good.items():
            f = re.sub(r'\b(%s\w+)\(' % meta['prefix'], r'V_\1(', f).replace(f'V_{n}(', f'D_{n}(', 1)
            for (k, va), arr in meta['glob'].items():
                if arr and va is None: f = re.sub(r'(?<!&)(?<!\*\))\b%s\b(?!\[)' % k, f'(*{k})', f)
                elif arr: f = re.sub(r'(?<!&)(?<!\*\))\b%s_%X\b(?!\[)' % (k, va), f'(*{k}_{va:X})', f)
            src.append(f)
            lines.append((at + 1, at + f.count('\n'), n))
            at += f.count('\n')
        open(work + '/d.c', 'w').write(''.join(src))
        c = run('gcc', '-c', *opts, 'd.c', '-o', 'd.o')
        if not c.returncode: break
        bad = {}
        fn = None
        for l in c.stderr.split('\n'):
            m = re.search(r"In function 'D_(\w+)'", l)
            if m: fn = m[1]
            elif fn in good and re.match(r'(?!d\.c)\S.*: error: ', l): bad.setdefault(fn, (1, l.split('error: ')[1]))
        for m in re.finditer(r'd\.c:(\d+):\d+: error: ([^\n]*)', c.stderr):
            for a, b, n in lines:
                if a <= int(m[1]) <= b: bad.setdefault(n, (int(m[1]), m[2]))
        for m in re.finditer(r'd\.c:(\d+):\d+: error: ([^\n]*)', c.stderr):
            if int(m[1]) < lines[0][0]:
                l = ''.join(src).split('\n')[int(m[1]) - 1]
                q = re.search(r'\b[DV]_(\w+)\(', l)
                if q: bad.setdefault(q[1], (int(m[1]), m[2]))
        if not bad: return d, {'*': ('BUILD', c.stderr[:1500])}, raw
        body = ''.join(src).split('\n')
        for n, (l, w) in bad.items(): good.pop(n, None); res[n] = ('ARGS' if ('too few arguments' in w or 'too many arguments to function \'R_' in w) and narrow else 'COMPILE', w[:160] + ' | ' + body[l - 1].strip()[:160])
    und = run('gcc', *free, '-r', 'd.o', '-nostdlib', '-o', 'dd.o') and run('nm', '-u', 'd.o').stdout
    und = {l.split()[-1] for l in und.split('\n') if l.strip()}
    known = set(run('nm', 'rt.o').stdout.split()) | set('memcpy memmove memset memcmp strlen sqrt sqrtf fabs fabsf floor ceil _GLOBAL_OFFSET_TABLE_ __stack_chk_fail'.split())
    lack = {u for u in und if u not in known and not u.startswith('D_')}
    if lack:
        again = [n for n in good if any(re.search(r'\b%s\b' % re.escape(u), good[n]) for u in lack)]
        for n in again: res[n] = ('UNDEF', ' '.join(u for u in lack if re.search(r'\b%s\b' % re.escape(u), good[n]))); funcs.pop(n); sig_ = sig
        if again: return finish(d, meta, sig, funcs, res, raw, defs, opts, free, run, work, base, narrow, known)
    return link(d, meta, sig, good, res, raw, free, run, work, base, narrow)


def link(d, meta, sig, good, res, raw, free, run, work, base, narrow):
    names = [n for n in sig if n in good]
    gl = {k: exports(os.path.join(d, meta['file'])).get(k) for k in ('g_i', 'g_u', 'g_q', 'g_d', 'g_f', 'g_c', 'g_h', 'g_arr', 'g_bytes', 'g_reals')}
    funcs_head = {n: head(good[n]) for n in good}
    img = image(os.path.join(d, meta['file']))
    exp = exports(os.path.join(d, meta['file']))
    img += b'\0' * (-len(img) % 4096)
    open(work + '/img.bin', 'wb').write(img)
    c = (RT32 if narrow else RT64) + '#include <math.h>\n' + (EXTRA32 if narrow else '') + '#define GLOBAL static\n#define API static __attribute__((noinline))\n' + open(os.path.join(d, 'src.c')).read() + COMMON
    for n in names: c += f'extern char D_{n}[];\n'
    kinds = {'g_i': ('i32', 1), 'g_u': ('u32', 1), 'g_q': ('i64', 1), 'g_d': ('f64', 1), 'g_f': ('f32', 1), 'g_c': ('u8', 1), 'g_h': ('i16', 1), 'g_arr': ('i32', 8), 'g_bytes': ('u8', 16), 'g_reals': ('f64', 4)}
    c += 'static int globals(int how) {\n  int bad = 0; unsigned keep = g_r;\n'
    for g, (t, k) in kinds.items():
        if gl[g] is None: continue
        at = f'(({t}*)0x{base + gl[g]:X}UL)'
        mine = g if k > 1 else f'&{g}'
        value = 'rreal()' if t[0] == 'f' else 'rint_()'
        same = f'{"sd" if t == "f64" else "sf"}({mine}, {at}, {k})' if t[0] == 'f' else f'memcmp({mine}, {at}, sizeof {g})'
        c += f'  if (how == 0) for (int k = 0; k < {k}; ++k) {{ {t} v = ({t}){value}; {at}[k] = v; ({mine})[k] = v; }}\n  if (how == 2 && {same}) bad = 1;\n'
    c += '  if (how) g_r = keep; return bad;\n}\n'
    for k, n in enumerate(names):
        r, a = sig[n]
        ptr = {'S*': '&M{}.s', 'B*': 'M{}.b', 'I*': 'M{}.i', 'D*': 'M{}.d', 'H*': 'M{}.h', 'F*': 'M{}.f'}
        c += f'static void run_{k}(void) {{ g_r = {k * 7919 + 13}; for (int r = 0; r < 160; ++r) {{ fill();'
        for i, t in enumerate(a):
            if t in ('P8', 'P16', 'P4', 'P24'): c += f' {t} x{i}; memset(&x{i}, 0, sizeof x{i}); x{i}.a = rint_(); x{i}.b = {"rint_" if t == "P4" else "rreal"}();' + (f' x{i}.c = rint_(); x{i}.d = rint_();' if t == 'P24' else '')
            elif t not in ptr: c += f' {t} x{i} = ({t}){"rreal" if t[0] == "f" else "rint_"}();'
        args = lambda q: ', '.join(ptr[t].format(q) if t in ptr else f'x{i}' for i, t in enumerate(a))
        plain = [f'x{i}' for i, t in enumerate(a) if t == r and r[0] == 'f']
        nothing = f'if ({" || ".join(f"SAMEF(x, {q})" for q in plain)}) continue;' if plain and re.search(r'(?m)^void ', funcs_head[n]) else ''
        c += f' globals(0); {r} x = {n}({args(1)}); globals(1); {r} y = (({r}(*)({", ".join(PT.get(t, t) for t in a)}))D_{n})({args(2)});'
        c += f' if (!SAME{"F" if r[0] == "f" else "I"}(x, y)) {{ {nothing} say("RESULT", {k}, r); return; }} if (differs() || globals(2)) {{ say("MEMORY", {k}, r); return; }} }} if (g_round) say("ROUND", {k}, 0); }}\n'
        o = c[c.rindex(f'static void run_{k}('):].replace(f'run_{k}(', f'org_{k}(').replace('"RESULT"', '"ORG"').replace('"MEMORY"', '"ORG"')
        c += o.replace(f')D_{n})(', f')0x{base + exp[n]:X}UL)(')
    c += 'static volatile double zero_;\nSTART {\n  static const double v[] = {0.0, 1.0, -1.0, 0.5, 2.5, -3.75, 100.0, 1e-3, 1e10, -1e10, 1e300, 0.0, 0.0, 0.0, 255.0, 65536.5}; for (int k = 0; k < 16; ++k) RV[k] = v[k]; RV[11] = -zero_; RV[12] = 1.0 / zero_; RV[13] = zero_ / zero_;\n'
    c += f'  load("img.bin", 0x{base:X}ULL, {len(img)});\n' + ''.join(f'  each({k}, run_{k});\n' for k in range(len(names))) + ''.join(f'  each({k + 100000}, org_{k});\n' for k in range(len(names))) + '  END\n}\n'
    open(work + '/m.c', 'w').write(c)
    more = ['-nostdlib', '-static', '-no-pie', '-lgcc'] if narrow else ['-no-pie', '-lm']
    c = run('gcc', *free, '-O0', '-w', '-fwrapv', '-fno-strict-aliasing', '-ffp-contract=off', '-msse2', '-fno-math-errno', 'm.c', 'd.o', 'rt.o', *more, '-o', 'm')
    if c.returncode: return d, {'*': ('LINK', c.stderr[:1500])}, raw
    r = run('./m')
    for l in r.stdout.split('\n'):
        p = l.split()
        if len(p) == 3 and p[0] != 'NOMAP':
            k = int(p[1])
            if k >= 100000 and p[0] == 'ROUND': continue
            if p[0] == 'ORG' or k >= 100000: res[names[k % 100000]] = ('ORG', p[0] + ' ' + p[2]) if res.get(names[k % 100000]) else ('ok', 'org')
            else: res[names[k]] = (p[0], p[2])
        elif p: res['*'] = ('RUN', l)
    for n in names: res.setdefault(n, ('ok', ''))
    return d, res, raw


if __name__ == '__main__':
    dirs = sorted(x for x in (os.path.join(root, y) for y in os.listdir(root)) if os.path.exists(x + '/meta.json'))
    with ThreadPoolExecutor(12) as ex:
        def safe(d):
            try: return one(d)
            except Exception as e:
                import traceback
                return d, {'*': ('PY', traceback.format_exc()[-700:])}, {}
        for d, res, raw in ex.map(safe, dirs):
            json.dump({'res': res, 'raw': raw}, open(d + '/res.json', 'w'))
