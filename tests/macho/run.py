import collections, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
dump, llvm = os.path.abspath(sys.argv[1]), r'C:\Program Files\LLVM\bin'
MAGIC = {b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xca\xfe\xba\xbe'}
def macho(p): 
    with open(p, 'rb') as f: return f.read(4) in MAGIC and os.path.getsize(p) < 60e6
files = []
for a in sys.argv[2:]:
    files += [os.path.join(a, n) for n in sorted(os.listdir(a)) if os.path.isfile(os.path.join(a, n)) and not n.endswith('.o') and macho(os.path.join(a, n))] if os.path.isdir(a) else [a]
def tool(name, *args): return subprocess.run([os.path.join(llvm, name + '.exe'), *args], capture_output=True, text=True, errors='replace').stdout.splitlines()
def check(path):
    name, problems = os.path.basename(path), []
    with open(path, 'rb') as f: head = f.read(4096)
    universal = head[:4] == b'\xca\xfe\xba\xbe'
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, 'out.txt')
        r = subprocess.run([dump, path, out], capture_output=True, text=True)
        cpu = head[4:8]
        if cpu == b'\x0c\0\0\1' or 'arm' in name and universal: return name, [] if r.returncode == 1 and 'ARM' in r.stdout else ['an ARM file must be refused: ' + r.stdout], 'refused: ' + r.stdout.strip()
        if r.returncode: return name, ['does not load: ' + r.stdout.strip() + str(r.returncode)], ''
        ours = collections.defaultdict(list)
        for l in open(out, encoding='utf-8', errors='replace').read().splitlines(): ours[l[0]].append(l[2:])
    arch = ['--arch=x86_64'] if universal else []
    objdump = lambda *a: tool('llvm-objdump', '--macho', *arch, *a, path)
    undef = [s for s in ours['S'] if s.startswith('UNDEF ')]
    end = int(undef[0].split()[1], 16) if undef else 1 << 63
    def same(what, a, b):
        a, b = set(a), set(b)
        if a != b: problems.append(f'{what}: {len(a - b)} too many {sorted(a - b)[:4]}, {len(b - a)} missing {sorted(b - a)[:4]}')
        return len(b)
    counts = []
    want, seg = [], None
    lines = objdump('--private-headers')
    for i, l in enumerate(lines):
        if l.strip() == 'Section':
            f = dict(x.strip().split(None, 1) for x in lines[i + 1:i + 8] if len(x.split()) > 1)
            if int(f['size'], 16) and f['segname'] != '__LINKEDIT': want.append((f['sectname'], int(f['addr'], 16), int(f['size'], 16)))
    counts.append('%d sections' % same('sections', [(s.split()[0], int(s.split()[1], 16), int(s.split()[2], 16)) for s in ours['S'] if not s.startswith('UNDEF ')], want))
    starts = {int(l, 16) for l in objdump('--function-starts') if re.fullmatch(r'[0-9a-f]{8,16}', l)}
    stubs, pointers, kind = {}, {}, None
    for l in objdump('--indirect-symbols'):
        m = re.match(r'Indirect symbols for \((\w+),(\w+)\)', l)
        if m: kind = stubs if m.group(2) in ('__stubs', '__symbol_stub', '__auth_stubs') else pointers; continue
        m = re.match(r'0x([0-9a-f]+)\s+(\S+)(?:\s+(.+))?$', l)
        if m and kind is not None: kind[int(m.group(1), 16)] = m.group(3) if m.group(2).isdigit() else None
    counts.append('%d functions' % same('functions', [int(x, 16) for x in ours['F']], starts | set(stubs) | {a for n, a, _ in want if n == '__stub_helper'}))
    have, syms = {}, collections.defaultdict(set)
    for l in ours['N']: a, n = l.split(' ', 1); have[int(a, 16)] = n
    for l in tool('llvm-nm', *arch, '--no-sort', path):
        m = re.match(r'([0-9a-f]{8,16}) ([A-TV-Za-tv-z]) (.+)$', l)
        if m and m.group(2) not in 'aAuU-': syms[int(m.group(1), 16)].add(m.group(3))
    base = int(ours['B'][0].split()[0], 16)
    syms = {a: n for a, n in syms.items() if a >= base and a < end}
    for a, n in syms.items():
        if have.get(a) not in n: problems.append(f'symbol {a:X}: {have.get(a)!r}, not one of {sorted(n)[:3]}')
    for a, n in stubs.items():
        if n and have.get(a) != n: problems.append(f'stub {a:X}: {have.get(a)!r} instead of {n!r}')
    for a, n in pointers.items():
        if n and a not in syms and have.get(a) != n + '_ptr': problems.append(f'pointer {a:X}: {have.get(a)!r} instead of {n!r}')
    exports = {}
    for l in objdump('--exports-trie'):
        m = re.match(r'0x([0-9A-Fa-f]+)\s+(\S+)', l)
        if m: exports[m.group(2)] = int(m.group(1), 16)
    extra = [a for a in have if a < end and a not in syms and a not in stubs and a not in pointers and a not in exports.values()]
    if extra: problems.append(f'{len(extra)} names at addresses without one: {[(hex(a), have[a]) for a in extra[:4]]}')
    counts.append(f'{len(syms)} names')
    if exports: counts.append('%d exports' % same('exports', [(l.split(' ', 1)[1], int(l.split(' ', 1)[0], 16)) for l in ours['E'] if ' > ' not in l], exports.items()))
    imports, rebased, dylibs = {}, set(), {}
    fixups = any('LC_DYLD_CHAINED_FIXUPS' in l for l in lines)
    if fixups:
        for l in objdump('--dyld-info'):
            m = re.match(r'(\S+)\s+(\S+)\s+0x([0-9A-Fa-f]+)\s+0x([0-9A-Fa-f]+)\s+(\S+)\s*(.*)$', l)
            if not m: continue
            f = m.group(6).split()
            if m.group(5) == 'bind' and f[1] == 'weak' and f[2] in exports: rebased.add((int(m.group(3), 16), exports[f[2]]))
            elif m.group(5) == 'bind': imports[int(m.group(3), 16)] = f[2]; dylibs[f[2]] = f[1]
            elif m.group(5) == 'rebase': rebased.add((int(m.group(3), 16), int(m.group(6).split()[-1], 16)))
    else:
        for l in objdump('--bind'):
            m = re.match(r'(\S+)\s+(\S+)\s+0x([0-9A-Fa-f]+)\s+(\w+)\s+(-?\d+)\s+(.+?)\s+(\S+)(?: \(weak_import\))?$', l)
            if m: imports[int(m.group(3), 16)] = m.group(7); dylibs[m.group(7)] = m.group(6)
        for l in objdump('--lazy-bind'):
            m = re.match(r'(\S+)\s+(\S+)\s+0x([0-9A-Fa-f]+)\s+(.+?)\s+(\S+)$', l)
            if m: imports[int(m.group(3), 16)] = m.group(5); dylibs[m.group(5)] = m.group(4)
        for l in objdump('--rebase'):
            m = re.match(r'(\S+)\s+(\S+)\s+0x([0-9A-Fa-f]+)\s+pointer$', l)
            if m: rebased.add(int(m.group(3), 16))
    counts.append('%d imported pointers' % same('imported pointers', [(int(l.split(' ')[0], 16), l.split(' ', 1)[1]) for l in ours['I']], imports.items()))
    if fixups: counts.append('%d pointers' % same('pointers', [tuple(int(x, 16) for x in l.split()) for l in ours['R']], rebased))
    else: counts.append('%d pointers' % same('pointers', [int(l.split()[0], 16) for l in ours['R']], rebased - set(imports)))
    libs = {l.split(' ')[2]: l.split(' ')[1] for l in ours['L'] if l.count(' ') == 2}
    wrong = [n for n, d in dylibs.items() if not libs.get(n, '').startswith(d.split('.')[0]) and d not in ('flat-namespace', 'weak', 'main-executable')]
    if wrong: problems.append(f'{len(wrong)} imports from the wrong library: {[(n, libs.get(n), dylibs[n]) for n in wrong[:3]]}')
    counts.append(f'{len(ours["P"])} landing pads')
    return name, problems, ', '.join(counts)
bad = 0
with ThreadPoolExecutor(6) as ex:
    for name, problems, text in ex.map(check, files):
        print(f'{name}: {text}')
        for p in problems[:12]: print('    ' + p)
        bad += len(problems)
print(f'macho check: {len(files)} files, {bad} problems')
sys.exit(bad != 0)
