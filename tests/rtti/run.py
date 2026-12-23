import collections, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
tool = os.path.abspath(sys.argv[1]); llvm, nm = (rf'C:\Program Files\LLVM\bin\{n}.exe' for n in ('llvm-pdbutil', 'llvm-nm'))
LOCAL = re.compile(r'\?A0x|<lambda|@\?\w+@?\?\?')
KINDS = ('??_R0', '??_R1', '??_R2', '??_R3', '??_R4', '??_7', '_TI', '_CTA')
MAC = ('__ZTI', '__ZTS', '__ZTV')
def lines(*a): return subprocess.run(a, capture_output=True, text=True, errors='replace', encoding='utf-8').stdout.splitlines()
def kind(name): return next((k for k in KINDS if name.startswith(k)), None)
def mac(exe, whole):
    truth = {(int(p[0], 16), p[2]) for l in lines(nm, whole) if len(p := l.split()) == 3 and re.match('__ZT[ISV]', p[2])}
    ours = {(int(m.group(1), 16), m.group(2)) for l in lines(tool, exe, '--rtti') if (m := re.match(r'  0x([0-9A-F]+) (__ZT\S+)\t', l))}
    bad = [f'{a:X} not found: {n}' for a, n in sorted(truth - ours)] + [f'{a:X} is wrong: {n}' for a, n in sorted(ours - truth)]
    return os.path.basename(exe), collections.Counter(n[:5] for _, n in truth & ours), bad
def check(pair):
    exe, pdb = pair
    if not pdb.endswith('.pdb'): return mac(exe, pdb)
    sect = [int(m.group(1), 16) for l in lines(llvm, 'dump', '--section-headers', pdb) if (m := re.match(r'\s*([0-9A-F]+) virtual address', l))]
    truth, name = collections.defaultdict(set), None
    for l in lines(llvm, 'dump', '--publics', pdb):
        if m := re.search(r'S_PUB32 .*?`(.*)`', l): name = m.group(1)
        elif (m := re.search(r'addr = (\d+):(\d+)', l)) and name and 0 < int(m.group(1)) <= len(sect):
            n = name[1:] if name.startswith(('__TI', '__CTA')) else name
            n = re.sub(r'^_TI([CVU]+)(\d+)', r'_TI\2\1', n)
            if kind(n): truth[sect[int(m.group(1)) - 1] + int(m.group(2))].add(n)
            name = None
    out, ours, base = lines(tool, exe, '--rtti'), {}, None
    for l in out:
        if m := re.search(r'[Bb]ase\s*:?\s*(?:0x)?([0-9A-Fa-f]{6,16})', l): base = base or int(m.group(1), 16)
    for l in out:
        if m := re.match(r'  0x([0-9A-F]+) (\S+)\t(.*)$', l): ours[int(m.group(1), 16) - base] = (m.group(2), m.group(3))
    bad, count, known = [], collections.Counter(), {n for names in truth.values() for n in names}
    for a, names in sorted(truth.items()):
        k = kind(sorted(names)[0])
        if a not in ours:
            if k == '??_7': count['without RTTI'] += 1
            else: bad.append(f'{a:X} not found: {sorted(names)[0]}')
            continue
        count[k] += 1
        if ours[a][0] not in names: bad.append(f'{a:X} is {sorted(names)[0]}\n      not {ours[a][0]}')
    for a, (n, _) in ours.items():
        if a in truth: continue
        base = re.match(r'\?\?_R1(?:\??(?:\d|[A-P]*@)){4}(.*)8$', n)
        private = base and any(f'??_R0?A{k}{base.group(1)}@8' in known for k in 'VU')
        if LOCAL.search(n) or n in known or private: count['local'] += 1
        else: bad.append(f'{a:X} is not in the PDB: {n}')
    for a, (n, shown) in ours.items():
        if n[0] == '?' and (shown == n or '?' in shown.replace('`anonymous namespace\'', '')): bad.append(f'{a:X} not readable: {n} -> {shown}')
    return os.path.basename(exe), count, bad
pairs = list(zip(sys.argv[2::2], sys.argv[3::2])); failed = 0
with ThreadPoolExecutor(4) as ex:
    for name, count, bad in ex.map(check, pairs):
        failed += len(bad) + (not count)
        print(f'{name}: ' + ', '.join(f'{count[k]} {k}' for k in KINDS + MAC + ('local', 'without RTTI') if count[k]) + (f' | {len(bad)} WRONG' if bad else ''))
        for b in bad[:12]: print('   ', b[:400])
print(f'rtti check: {len(pairs)} files, {failed} problems')
sys.exit(1 if failed else 0)
