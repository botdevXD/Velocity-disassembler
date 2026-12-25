import collections, json, os, shutil, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import gen
CONFIGS = {
    'gc64_O1': ('elf', '-O1'), 'gc64_Os': ('elf', '-Os'), 'gc32_O1': ('elf32', '-O1'), 'gc32_Os': ('elf32', '-Os'), 'gc32_O3': ('elf32', '-O3'),
    'gc64_O0': ('elf', '-O0'), 'gc64_O2': ('elf', '-O2'), 'gc64_O3': ('elf', '-O3'), 'gc32_O2': ('elf32', '-O2'), 'gc32_O0': ('elf32', '-O0'),
}


TESTS = os.path.dirname(here)


def text(fns):
    s = gen.HEAD
    if any(True for _ in fns): s += '#define F2I(x) ((x) > -1e6 && (x) < 1e6 ? (i32)(x) : 7)\n'
    return s + 'API i64 zz_all(void) { return g_i + g_u + g_q + (i64)g_d + (i64)g_f + g_c + g_h + g_arr[1] + g_bytes[1] + (i64)g_reals[1]; }\n' + ''.join(gen.source(f) for f in fns)


def build(jobs, cli, root, prefix):
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    inc = subprocess.run(['gcc', '-print-file-name=include'], capture_output=True, text=True).stdout.strip()
    def make(j):
        name, conf, fns = j
        d = os.path.join(root, name)
        os.makedirs(d)
        arch, o = CONFIGS[conf]
        narrow = arch == 'elf32'
        open(d + '/src.c', 'w').write(text(fns))
        json.dump({'narrow': narrow, 'file': 't.so', 'prefix': prefix, 'fns': [(f.name, f.ret, [k for _, k in f.args]) for f in fns], 'base': 0x20000000}, open(d + '/meta.json', 'w'))
        pre = '#include <math.h>\n#define API __attribute__((visibility("default"), noinline))\n#include <string.h>\n#define GLOBAL __attribute__((visibility("default")))\n'
        if narrow: pre += '#define fabsf __builtin_fabsf\n#define sqrtf __builtin_sqrtf\n#undef sqrt\n#define sqrt __builtin_sqrt\n'
        open(d + '/t.c', 'w').write(pre + '#include "src.c"\n')
        free = ['-fno-math-errno', '-m32', '-mfpmath=sse', '-msse2', '-ffreestanding', '-nostdinc', '-I', TESTS + '/elf/linux32', '-isystem', inc, '-nostdlib', '-Wl,--hash-style=sysv'] if narrow else ['-s']
        r = subprocess.run(['gcc', '-w', o, *free, '-fwrapv', '-fno-strict-aliasing', '-ffp-contract=off', '-fno-stack-protector', '-shared', '-fPIC', '-Wl,-Bsymbolic', 't.c', '-lgcc' if narrow else '-lm', '-o', 't.so'], cwd=d, capture_output=True, text=True, errors='replace')
        if r.returncode: print(name, 'does not build:', r.stderr[:1200])
        elif narrow: subprocess.run(['strip', *sum((['-K', x] for x in ('__divdi3', '__moddi3', '__udivdi3', '__umoddi3', '__muldi3')), []), 't.so'], cwd=d)
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 2) // 2)) as ex: list(ex.map(make, jobs))
    def dec(j):
        d = os.path.join(root, j[0])
        m = json.load(open(d + '/meta.json'))
        try: r = subprocess.run([cli, m['file'], '--threads', '3', '--decompile-exports'] + ['--rebase', '0x20000000'], cwd=d, capture_output=True, text=True, errors='replace', timeout=100)
        except subprocess.TimeoutExpired: print(j[0], 'DECOMPILER HANGS'); open(d + '/out.txt', 'w').write('image base : 0x10000000\n'); return
        open(d + '/out.txt', 'w').write(r.stdout)
        if r.returncode: print(j[0], 'decompiler exit', r.returncode, r.stdout[-300:])
    with ThreadPoolExecutor(8) as ex: list(ex.map(dec, jobs))


def check(root):
    r = subprocess.run(['python3', '-I', here + '/check.py', TESTS, root], capture_output=True, text=True, errors='replace', timeout=500)
    if r.returncode or r.stderr.strip(): print(r.stderr[-1500:])


def rounds(cases, cli, root, limit, cap):
    left = {k: dict(c) for k, c in cases.items()}
    done = set()
    began = time.time()
    for step in range(limit):
        if time.time() - began > float(os.environ.get('BUDGET', '70')): break
        jobs, back = collections.defaultdict(list), {}
        n = 0
        for key, c in left.items():
            if key in done: continue
            cand = gen.reductions(c['fn'])
            if len(cand) > cap:
                k = max(1, len(cand) // cap)
                off = c.get('off', 0) % k
                cand = cand[off::k] if c.get('off', 0) else cand[:cap // 2] + cand[cap // 2::k]
            for g in cand:
                pre = f'q_{n}_'
                deps = gen.callees(g, c['deps'])
                names = {f.name: pre + f.name for f in deps}
                def ren(x): return tuple(ren(y) if isinstance(y, (tuple, list)) else y for y in ((x[0], names.get(x[1], x[1])) + tuple(x[2:]) if len(x) > 2 and x[0] == 'call' else x)) if isinstance(x, tuple) else [ren(y) for y in x] if isinstance(x, list) else x
                fs = [f.copy(name=names[f.name], body=ren(f.body)) for f in deps] + [g.copy(name=pre + 'x', body=ren(g.body))]
                jobs[c['conf']].append(fs)
                back[pre + 'x'] = (key, g)
                n += 1
        if not n: break
        js = []
        for conf, L in jobs.items():
            size = 500
            for i in range(0, len(L), size): js.append((f'{conf}.{i // size}', conf, [f for fs in L[i:i + size] for f in fs]))
        build(js, cli, root, 'q_')
        check(root)
        best = {}
        for j in js:
            p = os.path.join(root, j[0], 'res.json')
            if not os.path.exists(p): continue
            d = json.load(open(p))
            for name, (kind, why) in d['res'].items():
                if name in back:
                    key, g = back[name]
                    if kind == left[key]['kind'] or {kind, left[key]['kind']} <= {'RESULT', 'MEMORY', 'CRASH'}:
                        if kind == 'COMPILE' and why.split(' | ')[0][:18] != left[key]['why'].split(' | ')[0][:18]: continue
                        size = len(gen.source(g))
                        if key not in best or size < best[key][0]: best[key] = (size, g, d['raw'].get(name, ''), why, kind)
        for key, c in left.items():
            if key in done: continue
            if key in best and best[key][0] < len(gen.source(c['fn'])): c.update(fn=best[key][1], raw=best[key][2], why=best[key][3], off=0)
            else:
                c['off'] = c.get('off', 0) + 1
                if c['off'] > 1: done.add(key)
        print(f'  step {step + 1}: {n} candidates, {len(left) - len(done)} cases left', flush=True)
        if len(done) == len(left): break
    return left


def main():
    cli, root = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    seeds, count = sys.argv[3] if len(sys.argv) > 3 else '1-4', int(sys.argv[4]) if len(sys.argv) > 4 else 40
    keep = int(sys.argv[5]) if len(sys.argv) > 5 else 10
    confs = sys.argv[6].split(',') if len(sys.argv) > 6 else list(CONFIGS)
    a, _, b = seeds.partition('-')
    t = time.time()
    jobs, progs = [], {}
    for s in range(int(a), int(b or a) + 1):
        g = gen.Gen(s, flat=True)
        while len(g.fns) < count: g.fn()
        progs[s] = g.fns
        jobs += [(f's{s}.{c}', c, g.fns) for c in confs]
    build(jobs, cli, root, 't_')
    t1 = time.time()
    check(root)
    tot, fails = collections.defaultdict(collections.Counter), []
    for name, conf, fns in jobs:
        p = os.path.join(root, name, 'res.json')
        if not os.path.exists(p): print(name, 'NO RESULT'); continue
        d = json.load(open(p))
        for n, (kind, why) in d['res'].items():
            tot[conf][kind] += 1
            if n == '*': print(name, kind, why[:600])
            elif kind not in ('ok', 'CALLEE', 'ORG', 'ALIAS', 'ROUND', 'ARGS'): fails.append((name, conf, n, kind, why, d['raw'].get(n, '')))
    al = collections.Counter()
    for c in confs: print(f'{c:8}', dict(tot[c])); al.update(tot[c])
    print('all', dict(al), f'build {t1 - t:.0f}s check {time.time() - t1:.0f}s')
    cases = {}
    for name, conf, n, kind, why, raw in fails:
        fns = progs[int(name.split('.')[0][1:])]
        cases[f'{name}.{n}'] = {'conf': conf, 'fn': next(f for f in fns if f.name == n), 'deps': fns, 'kind': kind, 'why': why, 'raw': raw}
    if keep:
        seen, order = set(), []
        for k in sorted(cases, key=lambda k: len(gen.source(cases[k]['fn']))):
            q = (k.split('.')[0], k.split('.')[2])
            if q in seen: continue
            seen.add(q)
            order.append(k)
        order = order[:keep]
        small = rounds({k: cases[k] for k in order}, cli, root + '_r', 14, 80)
        show(small)
    wide = [k for k, c in cases.items() if c['conf'].startswith('gc64')]
    print(f'random check: {al["ok"]} of {sum(al.values())} right, {len(wide)} wrong in 64-bit, {len(cases) - len(wide)} in 32-bit')


def show(small):
    for k, c in sorted(small.items(), key=lambda x: len(gen.source(x[1]['fn']))):
        print('=' * 20, k, c['kind'], c['why'][:200])
        print(''.join(gen.source(f) for f in gen.callees(c['fn'], c['deps'])[:3])[:900] + gen.source(c['fn']))
        print(c['raw'][:1500])


if __name__ == '__main__': main()
