import collections, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
dump = os.path.abspath(sys.argv[1])
def elf(p):
    with open(p, 'rb') as f: h = f.read(20)
    return h[:4] == b'\x7fELF' and h[16] in (2, 3) and h[18] in (3, 62) and os.path.getsize(p) < 90e6
files = []
for a in sys.argv[2:]:
    if os.path.isdir(a):
        for d, _, names in os.walk(a): files += [os.path.join(d, n) for n in sorted(names) if os.path.getsize(os.path.join(d, n)) > 200 and elf(os.path.join(d, n))]
    else: files.append(a)
def tool(name, *args): return subprocess.run([name, *args], capture_output=True, text=True, errors='replace').stdout.splitlines()
def check(path):
    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, 'out.txt')
        r = subprocess.run([dump, path, out], capture_output=True, text=True)
        if r.returncode: return path, ['does not load: ' + r.stdout.strip() + r.stderr[-200:] + str(r.returncode)], ''
        ours = collections.defaultdict(list)
        for l in open(out, encoding='utf-8', errors='replace').read().splitlines(): ours[l[0]].append(l[2:])
    base = int(ours['B'][0].split()[0], 16)
    outside = [s for s in ours['S'] if s.startswith('extern ')]
    limit = int(outside[0].split()[1], 16) if outside else 1 << 63
    def same(what, a, b):
        a, b = set(a), set(b)
        if a != b: problems.append(f'{what}: {len(a - b)} too many {[x if isinstance(x, str) else hex(x) if isinstance(x, int) else x for x in sorted(a - b)[:5]]}, {len(b - a)} missing {[x if isinstance(x, str) else hex(x) if isinstance(x, int) else x for x in sorted(b - a)[:5]]}')
        return len(b)
    counts, want, runs = [], [], []
    for l in tool('readelf', '-SW', path):
        m = re.match(r'\s*\[\s*\d+\]\s(\S+)\s+(\S+)\s+([0-9a-f]+)\s([0-9a-f]+)\s([0-9a-f]+)\s([0-9a-f]+)\s+([A-Za-z]*)\s', l)
        if not m or 'A' not in m.group(7) or not int(m.group(5), 16) or (m.group(2) == 'NOBITS' and 'T' in m.group(7)): continue
        want.append((m.group(1), int(m.group(3), 16), int(m.group(5), 16)))
        if 'X' in m.group(7): runs.append(want[-1])
    if want: counts.append('%d sections' % same('sections', [(s.split()[0], int(s.split()[1], 16), int(s.split()[2], 16)) for s in ours['S'] if not s.startswith('extern ')], want))
    code = lambda a: any(s <= a < s + n for _, s, n in runs)
    plt = lambda a: any(s <= a < s + n for name, s, n in runs if name.startswith('.plt') or name == '.iplt')
    have = {}
    for l in ours['N']: a, n = l.split(' ', 1); have[int(a, 16)] = n
    syms, starts, cold, undefined = collections.defaultdict(set), set(), set(), set()
    for l in tool('readelf', '-sW', path):
        m = re.match(r'\s*\d+:\s+([0-9a-f]+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+\[[^\]]*\])?\s+(\S+)\s+(\S+)', l)
        if not m: continue
        a, kind, where, name = int(m.group(1), 16), m.group(3), m.group(6), m.group(7).split('@')[0]
        if where == 'UND': undefined.add(name); continue
        if where == 'ABS' or kind in ('SECTION', 'FILE', 'TLS') or a < base or a >= limit or name == '_end': continue
        if kind in ('FUNC', 'IFUNC', 'GNU_IFUNC') and code(a):
            if re.search(r'\.cold(\.|$)', name): cold.add(a); continue
            starts.add(a)
        if name.startswith('.L') or name.startswith('$'): continue
        syms[a].add(name if name.startswith('_Z') else name.replace('.', '_'))
    for a, n in syms.items():
        if have.get(a, '').split('@')[0] not in n: problems.append(f'symbol {a:X}: {have.get(a)!r}, not one of {sorted(n)[:3]}')
    counts.append(f'{len(syms)} names')
    found = {int(x, 16) for x in ours['F']}
    frames = {}
    for l in tool('readelf', '--debug-dump=frames-interp', path):
        m = re.search(r' FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)', l)
        if m: frames[int(m.group(1), 16)] = int(m.group(2), 16)
    pieces = {int(x.split()[0], 16) for x in ours['C']}
    lost = {a for a in starts if a not in found}
    if lost: problems.append(f'{len(lost)} functions missing {[hex(a) for a in sorted(lost)[:5]]}')
    lost = {a for a, b in frames.items() if b > a and code(a) and not plt(a) and a not in found and a not in pieces}
    if lost: problems.append(f'{len(lost)} functions from the unwind data missing {[hex(a) for a in sorted(lost)[:5]]}')
    if cold and not {a for a in cold if a in frames} <= pieces: problems.append(f'{len(cold - pieces)} cold parts are functions')
    wrong = [a for a in pieces if a in starts]
    if wrong: problems.append(f'{len(wrong)} functions are taken for parts of others')
    counts.append(f'{len(found)} functions, {len(pieces)} parts')
    stubs = 0
    for l in tool('objdump', '-d', '--no-show-raw-insn', *[f'--section={n}' for n, _, _ in runs if n.startswith('.plt') or n == '.iplt'], path) if any(plt(s) for _, s, _ in runs) else []:
        m = re.match(r'([0-9a-f]+) <(\S+)@plt>:', l)
        if not m: continue
        stubs += 1
        a = int(m.group(1), 16)
        if have.get(a) != m.group(2).replace('.', '_') and not (have.get(a, '').startswith('j_')): problems.append(f'stub {a:X}: {have.get(a)!r} instead of {m.group(2)!r}')
    counts.append(f'{stubs} stubs')
    pointers, named, at = set(), set(), 0
    with open(path, 'rb') as f: step = 8 if f.read(5)[4] == 2 else 4
    plain = {'R_X86_64_RELATIVE', 'R_X86_64_64', 'R_X86_64_GLOB_DAT', 'R_X86_64_JUMP_SLOT', 'R_X86_64_IRELATIVE', 'R_386_RELATIVE', 'R_386_32', 'R_386_GLOB_DAT', 'R_386_JUMP_SLOT', 'R_386_IRELATIVE'}
    for l in tool('readelf', '-rW', path):
        m = re.match(r'([0-9a-f]{8,16})\s+([0-9a-f]{8,16})\s+(R_\w+)(?:\s+([0-9a-f]+)\s+(\S+))?', l)
        if m and m.group(3) in plain:
            pointers.add(int(m.group(1), 16))
            name = (m.group(5) or '').split('@')[0]
            if name in undefined: named.add(name)
        elif re.fullmatch(r'\d+:\s+([0-9a-f]{8,16})\s+([0-9a-f]{8,16})\s*.*', l):
            v = int(l.split()[1], 16)
            if not v & 1: pointers.add(v); at = v + step; continue
            for k in range(1, 8 * step):
                if v >> k & 1: pointers.add(at + (k - 1) * step)
            at += (8 * step - 1) * step
    if want:
        counts.append('%d relocations' % same('relocations', [int(x.split()[0], 16) for x in ours['R'] + ours['I']], pointers))
        counts.append('%d imports' % same('imports', [l.split(' ', 1)[1] for l in ours['I']], named))
    return path, problems, ', '.join(counts)
bad = 0
with ThreadPoolExecutor(6) as pool:
    for path, problems, text in pool.map(check, files):
        bad += bool(problems)
        print(('WRONG ' if problems else 'ok    ') + os.path.basename(path) + ': ' + text + ''.join('\n      ' + p for p in problems[:8]) + (f'\n      and {len(problems) - 8} more' if len(problems) > 8 else ''))
print(f'{len(files)} files, {bad} wrong')
sys.exit(bad != 0)
