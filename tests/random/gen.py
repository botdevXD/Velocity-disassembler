import random

SIZE = {'i8': 1, 'u8': 1, 'i16': 2, 'u16': 2, 'i32': 4, 'u32': 4, 'i64': 8, 'u64': 8, 'f32': 4, 'f64': 8}
CNAME = {'i8': 'signed char', 'u8': 'unsigned char', 'i16': 'short', 'u16': 'unsigned short', 'i32': 'int', 'u32': 'unsigned', 'i64': 'long long', 'u64': 'unsigned long long', 'f32': 'float', 'f64': 'double', 'S*': 'S*', 'B*': 'unsigned char*', 'I*': 'int*', 'D*': 'double*', 'H*': 'short*', 'F*': 'float*', 'void': 'void'}
FIELDS = {'a': 'i32', 'b': 'u32', 'c': 'i64', 'd': 'f64', 'e': 'f32', 'f': 'i16', 'g': 'u8', 'h': 'i8', 'w': 'u16', 'x': 'u16', 'y': 'i32'}
ARRAYS = {'arr': ('i32', 6), 'name': ('u8', 16), 'v': ('f32', 4), 'm': ('f64', 2)}
TABLES = {'tab_i': ('i32', 16), 'tab_b': ('u8', 32), 'tab_h': ('i16', 16), 'tab_d': ('f64', 8), 'tab_f': ('f32', 8), 'tab_q': ('i64', 8)}
PTR = {'B*': ('u8', 64), 'I*': ('i32', 16), 'D*': ('f64', 8), 'H*': ('i16', 32), 'F*': ('f32', 16), 'A_i32_8': ('i32', 8), 'A_u8_16': ('u8', 16), 'A_i16_8': ('i16', 8), 'A_f64_4': ('f64', 4), 'A_f32_8': ('f32', 8), 'A_i64_4': ('i64', 4)}
GLOBALS = {'g_i': 'i32', 'g_u': 'u32', 'g_q': 'i64', 'g_d': 'f64', 'g_f': 'f32', 'g_c': 'u8', 'g_h': 'i16'}
GARRAYS = {'g_arr': ('i32', 8), 'g_bytes': ('u8', 16), 'g_reals': ('f64', 4)}
BITS = {'q1': 'u32', 'q2': 'u32', 'q3': 'u32', 'q4': 'u32', 's1': 'i32', 's2': 'i32', 's3': 'i32'}
VALUES = {'P8': {'a': 'i32', 'b': 'f32'}, 'P16': {'a': 'i64', 'b': 'f64'}, 'P4': {'a': 'u16', 'b': 'i16'}, 'P24': {'a': 'i32', 'b': 'f64', 'c': 'u8', 'd': 'i32'}}
INTS = ['i32', 'u32', 'i64', 'u64', 'i16', 'u16', 'i8', 'u8']
CONSTS = [0, 1, 2, 3, 5, 7, 8, 10, 13, 16, 31, 32, 60, 63, 64, 100, 127, 128, 255, 256, 1000, 1023, 4096, 32767, 32768, 65535, 65536, 0x7FFFFFFF, 0xDEADBEEF, 0x80000000, 0xFFFFFFFF, 0x55555555, 0x01010101]
FCONSTS = [0.0, 1.0, 0.5, 2.0, -1.0, 3.25, 0.1, 100.0, 1e-3, 1e10, -0.75, 1024.0]

HEAD = '''typedef signed char i8; typedef unsigned char u8; typedef short i16; typedef unsigned short u16; typedef int i32; typedef unsigned u32; typedef long long i64; typedef unsigned long long u64; typedef float f32; typedef double f64;
typedef struct S { i32 a; u32 b; i64 c; f64 d; f32 e; i16 f; u8 g; i8 h; i32 arr[6]; u8 name[16]; f32 v[4]; f64 m[2]; u16 w; u16 x; i32 y; u32 q1 : 3, q2 : 7, q3 : 12, q4 : 10; i32 s1 : 5, s2 : 11, s3 : 16; } S;
typedef struct { i32 a; f32 b; } P8; typedef struct { i64 a; f64 b; } P16; typedef struct { u16 a; i16 b; } P4; typedef struct { i32 a; i32 pad; f64 b; u8 c; i32 d; } P24;
typedef u8* Bp; typedef i32* Ip; typedef f64* Dp; typedef i16* Hp; typedef f32* Fp;
GLOBAL i32 g_i; GLOBAL u32 g_u; GLOBAL i64 g_q; GLOBAL f64 g_d; GLOBAL f32 g_f; GLOBAL u8 g_c; GLOBAL i16 g_h; GLOBAL i32 g_arr[8]; GLOBAL u8 g_bytes[16]; GLOBAL f64 g_reals[4];
static const i32 tab_i[16] = {3, -7, 100, 0, 65536, -1, 42, 9, 0x7FFFFFFF, -2147483647 - 1, 5, 12, -300, 77, 1, 2};
static const u8 tab_b[32] = {1, 2, 255, 128, 7, 9, 64, 33, 0, 200, 17, 5, 6, 90, 65, 48, 57, 97, 122, 32, 10, 13, 99, 111, 222, 3, 4, 8, 16, 127, 129, 250};
static const i16 tab_h[16] = {-1, 5, 300, -300, 32767, -32768, 0, 7, 9, 1000, -1000, 12, 55, 2, 3, 4};
static const f64 tab_d[8] = {0.5, -1.25, 3.0, 1e6, 0.1, -0.0, 7.5, 2.0};
static const f32 tab_f[8] = {1.5f, -2.0f, 0.25f, 100.0f, 0.1f, 9.0f, -7.5f, 3.0f};
static const i64 tab_q[8] = {1, -1, 0x123456789ABCDEFLL, 5000000000LL, 0, -5000000000LL, 77, 0x7FFFFFFFFFFFFFFFLL};
'''


def isf(t): return t[0] == 'f'
def signed(t): return t[0] == 'i'


def promote(t): return t if isf(t) or SIZE[t] >= 4 else 'i32'


def common(a, b):
    if isf(a) or isf(b):
        return 'f64' if 'f64' in (a, b) else 'f32'
    a, b = promote(a), promote(b)
    if a == b: return a
    if SIZE[a] != SIZE[b]: return a if SIZE[a] > SIZE[b] else b
    return a if a[0] == 'u' else b


class Fn:
    def __init__(self, name, ret, args, locs, body, calls=()):
        self.name, self.ret, self.args, self.locs, self.body = name, ret, args, locs, body

    def copy(self, **k):
        f = Fn(self.name, self.ret, list(self.args), list(self.locs), self.body)
        for a, b in k.items(): setattr(f, a, b)
        return f


class Gen:
    def __init__(self, seed, prefix='t_', flat=False):
        self.flat = flat
        self.r = random.Random(seed)
        self.prefix = prefix
        self.fns = []

    def pick(self, xs): return self.r.choice(xs)
    def chance(self, p): return self.r.random() < p

    def const(self, t):
        if isf(t): return ('c', self.pick(FCONSTS), t)
        v = self.pick(CONSTS) if self.chance(0.7) else self.r.randrange(0, 1 << self.pick([4, 8, 16, 31]))
        if self.chance(0.2): v = -v
        if SIZE[t] == 8 and self.chance(0.15): v = self.pick([0x100000000, 0x123456789AB, -0x100000001, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFF])
        n = SIZE[t] * 8
        v &= (1 << n) - 1
        if signed(t) and v >> (n - 1): v -= 1 << n
        return ('c', v, t)

    def leaf(self, t=None):
        vs = [('v', n, k) for n, k in self.vars if k in SIZE and (t is None or isf(k) == isf(t))]
        ps = [(n, k) for n, k in self.vars if k in PTR or k == 'S*']
        ss = [(n, f, q) for n, k in self.vars if k in VALUES for f, q in VALUES[k].items() if t is None or isf(q) == isf(t)]
        x = self.r.random()
        if ss and self.chance(0.4):
            n, f, q = self.pick(ss)
            return ('sv', n, f, q)
        if self.globals and self.chance(0.3):
            if self.chance(0.7):
                g = [g for g, q in GLOBALS.items() if t is None or isf(q) == isf(t)]
                g = self.pick(g)
                return ('g', g, GLOBALS[g])
            g = [g for g, (q, _) in GARRAYS.items() if t is None or isf(q) == isf(t)]
            g = self.pick(g)
            return ('t', g, self.index(GARRAYS[g][1]), GARRAYS[g][0])
        if ps and x < 0.28:
            n, k = self.pick(ps)
            if k == 'S*':
                if (t is None or not isf(t)) and self.chance(0.15):
                    f = self.pick(list(BITS))
                    return ('f', n, f, BITS[f])
                if self.chance(0.7):
                    f = [f for f, ft in FIELDS.items() if t is None or isf(ft) == isf(t)]
                    if f:
                        f = self.pick(f)
                        return ('f', n, f, FIELDS[f])
                f = [f for f, (ft, _) in ARRAYS.items() if t is None or isf(ft) == isf(t)]
                f = self.pick(f)
                return ('fa', n, f, self.index(ARRAYS[f][1]), ARRAYS[f][0])
            et, cnt = PTR[k]
            if t is None or isf(et) == isf(t): return ('m', n, self.index(cnt), et)
        if x < 0.36:
            f = [f for f, (ft, _) in TABLES.items() if t is None or isf(ft) == isf(t)]
            f = self.pick(f)
            return ('t', f, self.index(TABLES[f][1]), TABLES[f][0])
        if vs and x < 0.85: return self.pick(vs)
        return self.const(t or self.pick(INTS + ['f32', 'f64']))

    def index(self, n):
        if self.chance(0.35): return ('c', self.r.randrange(n), 'i32')
        vs = [('v', a, k) for a, k in self.vars if k in INTS]
        if not vs: return ('c', self.r.randrange(n), 'i32')
        v = self.pick(vs)
        m = n - 1
        if n & m: return ('b', '%', ('cast', v, 'u32'), ('c', n, 'u32'), 'u32')
        return ('b', '&', v, ('c', m, 'i32'), common(v[2], 'i32'))

    def cond(self, d):
        x = self.r.random()
        if d > 0 and x < 0.2: return ('b', self.pick(['&&', '||']), self.cond(d - 1), self.cond(d - 1), 'i32')
        if x < 0.28: return ('u', '!', self.expr(d - 1, self.pick(INTS)), 'i32')
        if x < 0.36: return self.expr(d - 1, self.pick(INTS))
        fl = self.chance(self.fp)
        a = self.expr(d - 1, 'f64' if fl and self.chance(0.6) else 'f32' if fl else self.pick(INTS))
        b = self.expr(d - 1, a[-1]) if self.chance(0.5) else self.const(a[-1])
        if a[-1] == 'f32' and b[0] == 'c' and b[1] in (0.1, 1e-3): b = ('c', 0.5, 'f32')
        return ('b', self.pick(['<', '<=', '>', '>=', '==', '!=']), a, b, 'i32')

    def expr(self, d, t=None):
        t = t or (self.pick(['f32', 'f64']) if self.chance(self.fp) else self.pick(INTS))
        e = self.raw(d, t)
        return e if e[-1] == t else self.conv(e, t)

    def conv(self, e, t):
        s = e[-1]
        if isf(s) and not isf(t): return ('f2i', e, t if SIZE[t] == 4 and signed(t) else 'i32') if t == 'i32' else ('cast', ('f2i', e, 'i32'), t)
        return ('cast', e, t)

    def raw(self, d, t):
        if d <= 0 or self.chance(0.15): return self.leaf(t)
        x = self.r.random()
        if isf(t):
            if x < 0.55: return self.bin(self.pick(['+', '-', '*', '+', '-', '*', '/']), self.expr(d - 1, t), self.expr(d - 1, t))
            if x < 0.65: return ('u', '-', self.expr(d - 1, t), t)
            if x < 0.72: return ('fn', 'fabs' if t == 'f64' else 'fabsf', [self.expr(d - 1, t)], t)
            if x < 0.76: return ('fn', 'sqrt' if t == 'f64' else 'sqrtf', [self.expr(d - 1, t)], t)
            if x < 0.86: return ('cast', self.expr(d - 1, self.pick(['i32', 'i32', 'u32', 'i64', 'i16', 'u8', 'f32', 'f64'])), t)
            if x < 0.93: return ('?', self.cond(d - 1), self.expr(d - 1, t), self.expr(d - 1, t), t)
            return self.call(d, t) or self.leaf(t)
        if x < 0.42:
            u = self.pick(INTS)
            return self.bin(self.pick(['+', '-', '*', '&', '|', '^', '+', '-']), self.expr(d - 1, t if self.chance(0.6) else u), self.expr(d - 1, t))
        if x < 0.50:
            c = self.pick([2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 60, 64, 100, 125, 255, 256, 641, 1000, 3600, 65536, 1000000007])
            if signed(t) and self.chance(0.15): c = -c
            u = promote(t)
            return self.bin(self.pick(['/', '%']), self.expr(d - 1, t), ('c', c, u))
        if x < 0.55:
            u = promote(t)
            v = ('b', '+', ('b', '&', self.expr(d - 1, t), ('c', self.pick([7, 15, 255, 4095]), u), u), ('c', 1, u), u)
            return self.bin(self.pick(['/', '%']), self.expr(d - 1, t), v)
        if x < 0.68:
            u = promote(t)
            n = SIZE[u] * 8 - 1
            s = ('c', self.r.randrange(1, n + 1), 'i32') if self.chance(0.65) else ('b', '&', self.expr(d - 1, 'i32'), ('c', n, 'i32'), 'i32')
            return ('b', self.pick(['<<', '>>', '>>']), self.expr(d - 1, t), s, u)
        if x < 0.74: return ('u', self.pick(['-', '~']), self.expr(d - 1, t), promote(t))
        if x < 0.82: return self.cond(d - 1)
        if x < 0.90: return ('?', self.cond(d - 1), self.expr(d - 1, t), self.expr(d - 1, t), t)
        if x < 0.95: return ('cast', self.expr(d - 1, self.pick(INTS + (['f32', 'f64'] if self.fp else []))), t) if not self.fp else self.conv(self.expr(d - 1), t)
        if x < 0.97:
            v = [('v', n, k) for n, k in self.vars if k in ('u32', 'u64')]
            if v:
                v = self.pick(v)
                n, k = SIZE[v[2]] * 8, self.r.randrange(1, SIZE[v[2]] * 8)
                return ('b', '|', ('b', '<<', v, ('c', k, 'i32'), v[2]), ('b', '>>', v, ('c', n - k, 'i32'), v[2]), v[2])
        return self.call(d, t) or self.leaf(t)

    def bin(self, op, a, b):
        if op == '/' and b[0] == 'c' and not b[1]: b = ('c', 2.0 if isf(b[2]) else 3, b[2])
        return ('b', op, a, b, common(a[-1], b[-1]))

    def call(self, d, t):
        fs = [f for f in self.fns if (f.ret == t or f.ret != 'void' and isf(f.ret) == isf(t))]
        if not fs or not self.calls: return None
        f = self.pick(fs[-12:])
        args = []
        for _, k in f.args:
            if k in VALUES:
                have = [n for n, q in self.vars if q == k]
                if not have: return None
                args.append(('v', self.pick(have), k))
            elif k[-1] == '*':
                have = [n for n, q in self.vars if q == k or (k in PTR and q[:2] == 'A_' and PTR[q][0] == PTR[k][0] and PTR[q][1] >= PTR[k][1])]
                if not have: return None
                args.append(('v', self.pick(have), k))
            else: args.append(self.expr(d - 2, k))
        return ('call', f.name, args, f.ret)

    def target(self):
        ps = [(n, k) for n, k in self.vars if k in PTR or k == 'S*']
        if self.globals and self.chance(0.35):
            if self.chance(0.6):
                g = self.pick(list(GLOBALS))
                return ('g', g, GLOBALS[g])
            g = self.pick(list(GARRAYS))
            return ('t', g, self.index(GARRAYS[g][1]), GARRAYS[g][0])
        if ps and self.chance(0.35):
            n, k = self.pick(ps)
            if k == 'S*':
                if self.chance(0.15):
                    f = self.pick(list(BITS))
                    return ('f', n, f, BITS[f])
                if self.chance(0.7):
                    f = self.pick(list(FIELDS))
                    return ('f', n, f, FIELDS[f])
                f = self.pick(list(ARRAYS))
                return ('fa', n, f, self.index(ARRAYS[f][1]), ARRAYS[f][0])
            return ('m', n, self.index(PTR[k][1]), PTR[k][0])
        vs = [('v', n, k) for n, k in self.vars if k in SIZE and n not in self.busy]
        return self.pick(vs)

    def block(self, d, n): return [self.stmt(d) for _ in range(n)]

    def bulk(self):
        ps = [(n, k) for n, k in self.vars if k in PTR]
        if not ps: return None
        n, k = self.pick(ps)
        t, c = PTR[k]
        same = [(a, q) for a, q in ps if a != n and PTR[q][0] == t]
        x = self.r.random()
        if x < 0.25: return ('set', n, self.pick([0, 0, 0xFF, 1]), SIZE[t] * self.pick([c, c // 2, c]))
        if x < 0.45 and same:
            a, q = self.pick(same)
            return ('copy', n, a, SIZE[t] * min(c, PTR[q][1]))
        i = f'i{len(self.locs)}'
        self.locs.append((i, 'i32'))
        v = ('v', i, 'i32')
        lim = min([c] + [PTR[q][1] for _, q in same])
        src = ('m', self.pick(same)[0], v, t) if same and self.chance(0.6) else ('m', n, v, t)
        other = self.pick([('m', n, v, t), self.const(t)] + [('v', a, q) for a, q in self.vars if q == t and a not in self.busy])
        if x < 0.75:
            e = self.bin(self.pick(['+', '-', '*'] if isf(t) else ['+', '-', '&', '|', '^', '+', '*']), src, other)
            return ('for', i, ('c', lim, 'i32'), [('=', ('m', n, v, t), e if e[-1] == t else ('cast', e, t))])
        sums = [('v', a, q) for a, q in self.vars if q in SIZE and isf(q) == isf(t) and a not in self.busy]
        if not sums: return None
        s = self.pick(sums)
        e = ('?', self.bin2('<', src, other), src, other, t) if self.chance(0.3) else src
        return ('for', i, ('c', lim, 'i32'), [('op', self.pick(['+=', '+=', '^=', '-=']) if not isf(t) else '+=', s, e if e[-1] == s[2] else ('cast', e, s[2]))])

    def bin2(self, op, a, b): return ('b', op, a, b, 'i32')

    def stmt(self, d):
        x = self.r.random()
        if self.chance(self.bulky):
            s = self.bulk()
            if s: return s
        if d > 0:
            if x < 0.22: return ('if', self.cond(1), self.block(d - 1, self.pick([1, 1, 2])), self.block(d - 1, self.pick([0, 0, 1, 2])))
            if x < 0.32 and len(self.busy) < 2:
                i = f'i{len(self.locs)}'
                self.locs.append((i, 'i32'))
                self.vars.append((i, 'i32'))
                self.busy.append(i)
                lim = ('c', self.pick([3, 4, 8, 15, 16, 17]), 'i32') if self.chance(0.6) else ('b', '&', self.expr(1, 'i32'), ('c', self.pick([7, 15, 31]), 'i32'), 'i32')
                self.loops += 1
                b = self.block(d - 1, self.pick([1, 2]))
                self.loops -= 1
                self.busy.pop()
                return (self.pick(['for', 'for', 'down', 'do']), i, lim, b)
            if x < 0.40:
                base, step = self.pick([(0, 1), (0, 1), (1, 1), (10, 1), (-2, 1), (97, 1), (0, 3), (5, 10), (1, 40)]), 0
                ks = sorted(self.r.sample([base[0] + base[1] * k for k in range(self.pick([5, 8, 12, 30]))], self.pick([3, 4, 5])) + ([self.pick([200, 1000, 70000])] if self.chance(0.2) else []))
                t = self.pick(['i32', 'i32', 'u32', 'u8', 'i16', 'i64'])
                lo, hi = (0, 255) if t == 'u8' else (-32768, 32767) if t == 'i16' else (0, 1 << 30) if t[0] == 'u' else (-100, 1 << 30)
                ks = [k for k in dict.fromkeys(ks) if lo <= k <= hi]
                return ('switch', self.expr(1, t), [(k, self.block(d - 1, 1), self.chance(0.8)) for k in ks], self.block(d - 1, self.pick([0, 1])))
            if x < 0.44 and self.loops: return ('if', self.cond(1), [(self.pick(['break', 'continue']),)], [])
            if x < 0.48: return ('if', self.cond(1), [('ret', self.expr(1, self.ret))], [])
        t = self.target()
        if x > 0.9 and t[-1] in INTS: return ('op', self.pick(['+=', '-=', '^=', '|=']), t, self.expr(1, t[-1]))
        return ('=', t, self.expr(self.pick([1, 2, 2, 3]), t[-1]))

    def fn(self):
        n = len(self.fns)
        style = self.pick(['int', 'int', 'small', 'wide', 'float', 'mixed', 'mixed', 'mem', 'cond', 'bulk', 'value'])
        self.globals = self.chance(0.2)
        self.bulky = 0.45 if style == 'bulk' else 0.03
        self.fp = {'bulk': 0.25, 'value': 0.3, 'int': 0, 'small': 0, 'wide': 0, 'float': 0.8, 'mixed': 0.35, 'mem': 0.2, 'cond': 0.3}[style]
        pool = {'bulk': ['i32', 'B*', 'I*', 'D*', 'H*', 'F*', 'I*', 'B*', 'f32', 'i16'], 'value': ['i32', 'f64', 'P8', 'P16', 'P4', 'P24', 'u8'], 'int': ['i32', 'u32', 'i32', 'u32', 'i64'], 'small': ['i8', 'u8', 'i16', 'u16', 'i32'], 'wide': ['i64', 'u64', 'i32', 'u32'], 'float': ['f32', 'f64', 'f64', 'i32'], 'mixed': INTS + ['f32', 'f64', 'f32', 'f64'], 'mem': ['i32', 'u8', 'S*', 'B*', 'I*', 'D*', 'S*'], 'cond': ['i32', 'f64', 'u32', 'i64', 'f32', 'u8']}[style]
        if self.flat: pool = [q for q in pool if q not in ('P16', 'P24')]
        args = [(f'a{k}', self.pick(pool)) for k in range(self.pick([1, 2, 2, 3, 3, 4, 5, 7]))]
        if style != 'mem' and self.chance(0.25): args.insert(self.r.randrange(len(args) + 1), ('p', self.pick(['S*', 'B*', 'I*', 'D*'])))
        if all(k not in SIZE for _, k in args): args.append(('z', 'i32'))
        self.calls = self.chance(0.35)
        self.ret = self.pick([t for t in pool if t in SIZE] + (['f64'] if self.fp else []))
        self.vars, self.locs, self.busy, self.loops = list(args), [], [], 0
        body = []
        for k in range(self.pick([0, 1, 1, 2, 3])):
            if self.chance(0.4 if style == 'bulk' else 0.06):
                a = self.pick([a for a in PTR if a[:2] == 'A_'])
                self.locs.append((f'l{k}', a))
                self.vars.append((f'l{k}', a))
                continue
            t = self.pick([t for t in pool if t in SIZE])
            e = self.expr(self.pick([1, 2]), t)
            self.locs.append((f'l{k}', t))
            self.vars.append((f'l{k}', t))
            body.append(('=', ('v', f'l{k}', t), e))
        body += self.block(self.pick([0, 1, 2, 2]), self.pick([0, 1, 2, 3, 4]))
        body.append(('ret', self.expr(self.pick([1, 2, 3]), self.ret)))
        f = Fn(f'{self.prefix}{n}', self.ret, args, self.locs, body)
        self.fns.append(f)
        return f


def lit(v, t):
    if isf(t):
        s = repr(float(v))
        return f'({s}f)' if t == 'f32' else f'({s})' if s[0] == '-' else s
    if t in ('u64',): return f'{v}ULL'
    if t == 'i64': return '(-9223372036854775807LL - 1)' if v == -(1 << 63) else f'({v}LL)'
    if t == 'u32': return f'{v}u'
    if v == -(1 << 31): return '(-2147483647 - 1)'
    if SIZE[t] < 4: return f'(({t}){v})'
    return f'({v})' if v < 0 else str(v)


def E(e):
    k = e[0]
    if k == 'v': return e[1]
    if k == 'c': return lit(e[1], e[2])
    if k == 'f': return f'{e[1]}->{e[2]}'
    if k == 'sv': return f'{e[1]}.{e[2]}'
    if k == 'g': return e[1]
    if k == 'fa': return f'{e[1]}->{e[2]}[{E(e[3])}]'
    if k in ('m', 't'): return f'{e[1]}[{E(e[2])}]'
    if k == 'b': return f'({E(e[2])} {e[1]} {E(e[3])})'
    if k == 'u': return f'({e[1]}{E(e[2])})'
    if k == 'cast': return f'(({e[2]}){E(e[1])})'
    if k == 'f2i': return f'F2I({E(e[1])})'
    if k == '?': return f'({E(e[1])} ? {E(e[2])} : {E(e[3])})'
    if k in ('fn', 'call'): return f'{e[1]}({", ".join(E(a) for a in e[2])})'
    raise ValueError(k)


def ST(s, ind):
    p = '  ' * ind
    k = s[0]
    if k == '=': return f'{p}{E(s[1])} = {E(s[2])};\n'
    if k == 'op': return f'{p}{E(s[2])} {s[1]} {E(s[3])};\n'
    if k == 'ret': return f'{p}return {E(s[1])};\n'
    if k in ('break', 'continue'): return f'{p}{k};\n'
    if k == 'set': return f'{p}memset({s[1]}, {s[2]}, {s[3]});\n'
    if k == 'copy': return f'{p}memcpy({s[1]}, {s[2]}, {s[3]});\n'
    if k == 'if': return f'{p}if ({E(s[1])}) {{\n{BL(s[2], ind + 1)}{p}}}' + (f' else {{\n{BL(s[3], ind + 1)}{p}}}\n' if s[3] else '\n')
    i = s[1]
    if k == 'for': return f'{p}for ({i} = 0; {i} < {E(s[2])}; ++{i}) {{\n{BL(s[3], ind + 1)}{p}}}\n'
    if k == 'down': return f'{p}for ({i} = {E(s[2])}; {i} > 0; --{i}) {{\n{BL(s[3], ind + 1)}{p}}}\n'
    if k == 'do': return f'{p}{i} = 0;\n{p}do {{\n{BL(s[3], ind + 1)}{p}}} while (++{i} < {E(s[2])});\n'
    if k == 'switch':
        o = f'{p}switch ({E(s[1])}) {{\n'
        for v, b, br in s[2]: o += f'{p}case {v}:\n{BL(b, ind + 1)}' + (f'{p}  break;\n' if br else '')
        return o + (f'{p}default:\n{BL(s[3], ind + 1)}' if s[3] else '') + f'{p}}}\n'
    raise ValueError(k)


def BL(b, ind): return ''.join(ST(s, ind) for s in b)


T = {'S*': 'S*', 'B*': 'Bp', 'I*': 'Ip', 'D*': 'Dp', 'H*': 'Hp', 'F*': 'Fp'}


def proto(f, name=None): return f'{f.ret} {name or f.name}({", ".join(T.get(k, k) + " " + n for n, k in f.args)})'


def source(f): return f'API {proto(f)} {{\n' + ''.join(f'  {k} {n} = 0;\n' if k in SIZE else f'  {PTR[k][0]} {n}[{PTR[k][1]}] = {{0}};\n' for n, k in f.locs) + BL(f.body, 1) + '}\n'


def simpler(e):
    k, t = e[0], e[-1]
    subs = {'b': (2, 3), 'u': (2,), 'cast': (1,), 'f2i': (1,), '?': (1, 2, 3), 'm': (2,), 't': (2,), 'fa': (3,)}.get(k, ())
    out = []
    if k != 'c':
        for v in ((1.0, 0.0) if isf(t) else (1, 0)): out.append(('c', v, t))
    for i in subs:
        if k in ('m', 't', 'fa'):
            if e[i][0] != 'c': out.append(e[:i] + (('c', 1, 'i32'),) + e[i + 1:])
            continue
        s = e[i]
        if s[-1] == t: out.append(s)
        elif not (isf(s[-1]) and not isf(t)): out.append(('cast', s, t))
    if k in ('b', '?', 'u', 'cast', 'f2i'):
        for i in subs:
            for s in simpler(e[i]):
                if e[0] == 'b' and e[1] in ('/', '%', '<<', '>>') and i == 3: continue
                if e[0] == 'b' and s[-1] != e[i][-1]: continue
                out.append(e[:i] + (s,) + e[i + 1:])
    if k in ('fn', 'call'):
        for i, a in enumerate(e[2]):
            if a[-1] == t: out.append(a)
            if a[-1] not in SIZE: continue
            for s in simpler(a): out.append((k, e[1], e[2][:i] + [s] + e[2][i + 1:], t))
    if k == 'c' and not isf(t) and abs(e[1]) > 3: out.append(('c', 3, t))
    return out


def simplerBlock(b):
    out = []
    for i, s in enumerate(b):
        k = s[0]
        rest = lambda x: b[:i] + x + b[i + 1:]
        if k != 'ret' or i + 1 < len(b): out.append(rest([]))
        if k == 'if':
            out += [rest(list(s[2])), rest(list(s[3]))]
            out += [rest([(k, c, s[2], s[3])]) for c in simpler(s[1]) if not isf(c[-1])]
            out += [rest([(k, s[1], x, s[3])]) for x in simplerBlock(s[2])] + [rest([(k, s[1], s[2], x)]) for x in simplerBlock(s[3])]
        elif k in ('for', 'down', 'do'):
            if not any(q in repr(s[3]) for q in ("('break',)", "('continue',)")): out.append(rest(list(s[3])))
            if k != 'for': out.append(rest([('for',) + s[1:]]))
            if s[2][0] != 'c': out.append(rest([(k, s[1], ('c', 3, 'i32'), s[3])]))
            out += [rest([(k, s[1], s[2], x)]) for x in simplerBlock(s[3])]
        elif k == 'switch':
            for j in range(len(s[2])):
                if len(s[2]) > 1: out.append(rest([(k, s[1], s[2][:j] + s[2][j + 1:], s[3])]))
                v, x, br = s[2][j]
                out += [rest([(k, s[1], s[2][:j] + [(v, y, br)] + s[2][j + 1:], s[3])]) for y in simplerBlock(x)]
                if not br: out.append(rest([(k, s[1], s[2][:j] + [(v, x, True)] + s[2][j + 1:], s[3])]))
            if s[3]: out.append(rest([(k, s[1], s[2], [])]))
            out += [rest([(k, c, s[2], s[3])]) for c in simpler(s[1]) if not isf(c[-1])]
        elif k == '=': out += [rest([(k, s[1], x)]) for x in simpler(s[2])]
        elif k == 'op': out += [rest([(k, s[1], s[2], x)]) for x in simpler(s[3])] + [rest([('=', s[2], s[3])])]
        elif k == 'ret': out += [rest([(k, x)]) for x in simpler(s[1])]
    return out


def uses(f, n):
    def go(x): return x == ('v', n) if False else (len(x) > 1 and x[0] in ('v', 'f', 'sv', 'm', 'fa', 'for', 'down', 'do', 'set', 'copy') and n in x[1:3] or any(go(y) for y in x if isinstance(y, (tuple, list)))) if isinstance(x, (tuple, list)) else False
    return go(f.body)


def reductions(f):
    out = [f.copy(body=b) for b in simplerBlock(f.body)]
    for i, (n, k) in enumerate(f.locs):
        if not uses(f, n): out.insert(0, f.copy(locs=f.locs[:i] + f.locs[i + 1:]))
    for i in range(len(f.args)):
        if len(f.args) > 1 and not uses(f, f.args[i][0]): out.insert(0, f.copy(args=f.args[:i] + f.args[i + 1:]))
    return out


def callees(f, all_):
    names = set()
    def go(x):
        if isinstance(x, (tuple, list)):
            if len(x) > 2 and x[0] == 'call': names.add(x[1])
            for y in x: go(y)
    go(f.body)
    return [g for g in all_ if g.name in names]
