import json, os, random, re, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(here), 'random'))
import gen, run

M32 = 0xFFFFFFFF
MACROS = '''#define ROL(x, n) ((u32)(x) << ((n) & 31) | (u32)(x) >> (-(n) & 31))
#define ROW(x, n) ((u16)((u16)(x) << (n) | (u16)(x) >> (16 - (n))))
#define JUNK(...) __asm__ volatile(".byte " #__VA_ARGS__)
typedef struct { i32 x, y; u32 z; } Box;
static inline __attribute__((always_inline)) u32 kept(u32 x) { __asm__("" : "+r"(x)); return x; }
'''
BAD = ['0x0f,0x0b', '0xcb', '0xed,0x09,0xd5', '0x87,0xe0', '0x00,0x00,0xf4', '0xd1,0x5f,0x76,0x89,0x32,0x29,0xd4', '0x95,0xa7', '0x29,0x2f,0x55', '0xe3,0x05,0x59', '0x64,0x81,0x98,0xe9,0x58,0x21,0xfe', '0xc8,0x20,0x81,0xc2', '0x48,0xb8', '0xe9', '0x0f,0x84,0x11,0x22', '0x68,0x55']


def rol(x, n): x &= M32; n &= 31; return ((x << n) | (x >> (32 - n))) & M32 if n else x
def row(x, n): x &= 0xFFFF; return ((x << n) | (x >> (16 - n))) & 0xFFFF


def shows(text, n): return bool(re.search(rf'\b({n}|0x{n:X})\b', text))


class Tangle:
    def __init__(self, seed): self.r = random.Random(seed)

    def big(self): return self.r.getrandbits(32) | 0x01000000

    def keep(self, e): return f'kept({e})' if self.r.randrange(5) else e

    def hide(self, v, k, name='k'): return self.keep(self.form(v, k, name))

    def form(self, v, k, name):
        r = self.r
        a, m, n = self.big(), self.big() | 1, r.randrange(1, 31)
        form = r.randrange(6)
        if form == 0: return f'(ROL({name} ^ {a}u, {n}) + {(v - rol(k ^ a, n)) & M32}u)'
        if form == 1: return f'(({name} * {m}u) ^ {v ^ (k * m & M32)}u)'
        if form == 2: return f'(~({name} - {a}u) * {m}u + {(v - ((~(k - a) & M32) * m)) & M32}u)'
        if form == 3: return f'(ROL({a}u, {name} + {n}u) - {(rol(a, k + n) - v) & M32}u)'
        if form == 4: return f'(ROL(({name} | 1) * {m}u, {n}) ^ {rol((k | 1) * m, n) ^ v}u)'
        return f'({(v + rol(k + a, n)) & M32}u - ROL({name} + {a}u, {n}))'

    def never(self, k):
        r = self.r
        kind = r.randrange(6)
        if kind == 5:
            c = self.big()
            return f'(({{ volatile u32 t_ = {c}u; t_; }}) & 1) == {1 - (c & 1)}'
        if kind == 4: return f'((u64)&g_arr ^ {r.getrandbits(62) | 1 << 62}ull) == {r.getrandbits(62) | 1 << 63}ull'
        x, y = self.big(), self.big()
        if r.randrange(4) == 0: y = x
        ops = [o for o, t in (('<', x < y), ('>', x > y), ('<=', x <= y), ('>=', x >= y), ('==', x == y), ('!=', x != y)) if not t]
        return f'{self.hide(x, k)} {r.choice(ops)} {self.hide(y, k)}'

    def junk(self): return f'JUNK({self.r.choice(BAD)});'

    def same(self, e, v):
        m, a, n = self.big() | 1, self.big(), self.r.randrange(1, 31)
        if self.r.randrange(2): return self.keep(f'ROL(({e}) * {m}u, {n})') + f' == {rol(v * m, n)}u'
        return self.keep(f'(ROL(({e}) ^ {a}u, {n}) + {m}u)') + f' == {(rol(v ^ a, n) + m) & M32}u'

    def change(self): return f'v = {self.r.choice(["v + %du", "v ^ %du", "v * %du + 1u", "v - %du"]) % self.r.randrange(3, 60000)};'

    def real(self):
        self.marks.append(510007 + 13 * len(self.marks))
        return f'v ^= t_mark({self.marks[-1]}, v);'

    def fake(self):
        self.fakes.append(770017 + 13 * len(self.fakes))
        return f'v ^= t_mark({self.fakes[-1]}, v);'

    def part(self):
        n = next(self.free)
        return (f'(b >> {n * 3}) & 7' if n < 10 else f'p[{n - 10}] & 7'), 8

    def step(self, k, depth):
        r = self.r
        body = lambda: self.real() + ' ' + (' '.join(self.step(k, depth + 1) for _ in range(r.randrange(0, 2))) if depth < 2 else self.change())
        kind = r.randrange(14)
        if kind == 0: return f'v {r.choice("+-^")}= {self.hide(r.randrange(1, 99999), k)};'
        if kind == 1: return f'if ({self.never(k)}) {{ {self.junk()} }}'
        if kind == 2: return f'if ({self.never(k)}) {{ {self.fake()} {self.change()} }} else {{ {body()} }}'
        if kind == 3:
            e, n = self.part()
            return f'if ({self.same(e, r.randrange(n))}) {{ {body()} }} else {{ {body()} }}'
        if kind == 4:
            e, n = self.part()
            return f'if ({self.same(e, r.randrange(n))}) {{ {body()} }}'
        if kind == 5: return f'for (i = 0; i < (v & 3); ++i) {{ {self.change()} if ({self.never(k)}) {{ {self.junk()} }} }}'
        if kind == 6:
            e, n = self.part()
            c = r.randrange(n)
            return f'w = (i32)({e}); if ({self.same("(u32)w", c)}) {{ {self.real()} }} v += t_ext(&w, v & 7); if ({self.same("(u32)w", c)}) {{ {self.real()} }} else {{ {self.real()} }}'
        if kind == 7:
            c = r.randrange(1, 9)
            return f'w = {c}; v += t_ext(&w, v & 7); if ({self.same("(u32)w", c)}) {{ {self.real()} }} else {{ {self.real()} }} if ((u32)w < {self.hide(r.randrange(2, 7), k)}) {{ {self.real()} }}'
        if kind == 8:
            e, n = self.part()
            return f'if (({e}) {r.choice("<>")} {self.hide(r.randrange(2, 6), k)}) {{ {body()} }} else {{ {self.real()} }}'
        if kind == 9: return f'if ({self.never(k)}) c = {self.hide(r.randrange(1, 9999), k)}; else c = {r.randrange(1, 9999)}u; v += c;'
        if kind == 10:
            e, n = self.part()
            return f'c = ({e}) > 3 ? {self.hide(11, k)} : {self.hide(23, k)}; if ({self.same("c", 11)}) {{ {self.real()} }} else {{ {self.real()} }}'
        if kind == 11: return f'v += t_ext(&w, {self.hide(r.randrange(1, 99), k)});'
        if kind == 12:
            e, n = self.part()
            c = r.randrange(n)
            return f's.y = (i32)({e}); t_ext(&s.x, 2); if ({self.same("(u32)s.y", c)}) {{ {self.real()} }} else {{ {self.real()} }}'
        return self.change()

    def fn(self, name):
        r = self.r
        k, shift, m, n = r.randrange(4), r.randrange(0, 3), r.randrange(3, 60000) | 1, r.randrange(1, 15)
        self.marks, self.fakes, self.free = [], [], iter(range(26))
        lines = [f'i32 w = 0; u32 v = b, i = 0, c = 0; Box s = {{ 0 }}; u32 k = (a >> {shift}) & 3;', f'if ({self.keep(f"ROW(k * {m}u, {n})")} != {row(k * m, n)}) {{ p[0] = (i32)b; return {r.randrange(9999)}u; }}', self.real()]
        lines += [self.step(k, 0) for _ in range(r.randrange(3, 8))]
        lines.append(f'return v + i + (u32)w + (u32)s.z;')
        f = gen.Fn(name, 'u32', [('a', 'u32'), ('b', 'u32'), ('p', 'I*')], [], None)
        f.marks, f.fakes = self.marks, self.fakes
        f.text = f'API u32 {name}(u32 a, u32 b, Ip p) {{\n  ' + '\n  '.join(lines) + '\n}\n'
        return f


def main():
    cli, root = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    first, _, last = (sys.argv[3] if len(sys.argv) > 3 else '1-3').partition('-')
    count = int(sys.argv[4]) if len(sys.argv) > 4 else 60
    show = int(sys.argv[5]) if len(sys.argv) > 5 else 3
    confs = sys.argv[6].split(',') if len(sys.argv) > 6 else ['gc64_O0', 'gc64_O1', 'gc64_O2', 'gc64_Os', 'gc64_O3', 'gc32_O2', 'gc32_Os']
    ext = gen.Fn('t_ext', 'u32', [('q', 'I*'), ('w', 'u32')], [], None)
    ext.text = 'API u32 t_ext(Ip q, u32 w) { if (w & 1) q[0] = (i32)w; else q[0] ^= 1; return w * 3u; }\n'
    mark = gen.Fn('t_mark', 'u32', [('id', 'u32'), ('v', 'u32')], [], None)
    mark.text = 'API u32 t_mark(u32 id, u32 v) { g_u ^= id; return (v ^ id) * 5u; }\n'
    run.text = lambda fns: gen.HEAD + MACROS + ''.join(f.text for f in fns)
    jobs = []
    for seed in range(int(first), int(last or first) + 1):
        t = Tangle(seed)
        fns = [ext, mark] + [t.fn(f't_{i}') for i in range(count)]
        jobs += [(f's{seed}.{c}', c, fns) for c in confs]
    run.build(jobs, cli, root, 't_')
    run.check(root)
    good = bad = rest = 0
    marks = lost = fakes = left = 0
    for name, conf, fns in jobs:
        path = os.path.join(root, name, 'res.json')
        if not os.path.exists(path): print(name, 'NO RESULT'); bad += 1; continue
        d = json.load(open(path))
        for f in fns:
            kind, why = d['res'].get(f.name, ('MISSING', ''))
            raw = d['raw'].get(f.name, '')
            gone = [m for m in getattr(f, 'marks', []) if not shows(raw, m)]
            marks += len(getattr(f, 'marks', []))
            fakes += len(getattr(f, 'fakes', []))
            left += sum(shows(raw, m) for m in getattr(f, 'fakes', []))
            lost += len(gone)
            if gone and kind == 'ok': kind, why = 'LOST', f'real code is missing: {gone}'
            if kind == 'ok':
                good += 1
                continue
            if kind in ('LOST', 'RESULT', 'MEMORY', 'CRASH', 'NOBUILD', 'BUILD', 'HANG'): bad += 1
            else: rest += 1
            if show > 0:
                show -= 1
                print('=' * 20, name, f.name, kind, why[:300])
                print(f.text)
                print(raw[:6000])
    print(f'tangled check: {good} right, {bad} wrong, {rest} could not be compared; real parts missing {lost} of {marks}, fake parts left {left} of {fakes}')
    sys.exit(bad != 0)


main()
