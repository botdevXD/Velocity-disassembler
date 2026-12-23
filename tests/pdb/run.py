import collections, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
tool = os.path.abspath(sys.argv[1]); llvm = r'C:\Program Files\LLVM\bin\llvm-pdbutil.exe'
def lines(*a): return subprocess.run([llvm, 'dump', *a], capture_output=True, text=True, errors='replace', encoding='utf-8').stdout.splitlines()
def check(pair):
    exe, pdb = pair
    out = os.path.join(tempfile.mkdtemp(), 'o.txt')
    r = subprocess.run([tool, exe, pdb, out], capture_output=True, text=True, errors='replace')
    if r.returncode: return pdb, r.stdout + ' exit %d' % r.returncode, ['did not finish']
    bad = []
    def expect(ok, what):
        if not ok: bad.append(what)
    F, G, S, T, M, E, A, L = {}, {}, collections.defaultdict(list), {}, collections.defaultdict(list), collections.defaultdict(list), {}, collections.defaultdict(list)
    for l in open(out, encoding='utf-8', errors='replace').read().split('\n'):
        k, _, rest = l.partition(' ')
        if k == 'F': a, n, t, name = rest.split(' ', 3); F[int(a, 16)] = (int(n, 16), int(t, 16), name)
        elif k == 'G': a, t, name = rest.split(' ', 2); G[int(a, 16)] = (int(t, 16), name)
        elif k == 'S': a, name = rest.split(' ', 1); S[int(a, 16)].append(name)
        elif k == 'T': t, kind, size, full, id_, name = rest.split(' ', 5); T[int(t, 16)] = (int(kind), int(size), int(full), int(id_, 16), name)
        elif k == 'M': t, off, m, name = rest.split(' ', 3); M[int(t, 16)].append((name, int(m, 16), int(off)))
        elif k == 'E': t, v, name = rest.split(' ', 2); E[int(t, 16)].append((name, int(v)))
        elif k == 'A': a = rest.split(' '); A[int(a[0], 16)] = a[1:]
        elif k == 'L': a, rest = rest.split(' ', 1); L[int(a, 16)].append(rest)
    sect = []
    for l in lines('--section-headers', pdb):
        m = re.match(r'\s*([0-9A-F]+) virtual address', l)
        if m: sect.append(int(m.group(1), 16))
    def rva(seg, off): return sect[int(seg) - 1] + int(off) if 0 < int(seg) <= len(sect) else None
    procs, params, cur, last = collections.defaultdict(set), collections.defaultdict(set), None, None
    depth = 0
    for l in lines('--symbols', pdb):
        m = re.match(r'\s*\d+ \| (S_\w+) \[size = \d+\](?: `(.*)`)?', l)
        if m:
            last = m.groups()
            if re.match(r'S_(THUNK32|BLOCK32|INLINESITE|SEPCODE|[GL]PROC32\w*)$', last[0]): depth += 1
            if last[0] in ('S_END', 'S_INLINESITE_END', 'S_PROC_ID_END'): depth -= 1; cur = None if depth <= 0 else cur
            if last[0][2:8] in ('GPROC3', 'LPROC3'): cur = [last[1], None, None, []]; depth = 1
            continue
        if last and cur and last[0][2:8] in ('GPROC3', 'LPROC3'):
            m = re.search(r'addr = (\d+):(\d+), code size = (\d+)', l)
            if m: cur[1] = rva(*m.groups()[:2]); cur[2] = int(m.group(3))
            m = re.search(r'type = `', l)
            if m and cur[1] is not None: procs[cur[1]].add((cur[2], cur[0]))
        if last and cur and last[0] == 'S_LOCAL' and depth == 1:
            m = re.search(r'flags = (.*)$', l)
            if m and re.search(r'\bparam\b', m.group(1)): cur[3].append(last[1]); params[cur[1]].add(tuple(cur[3]))
    expect(set(F) == set(procs), f'functions: {len(F)} against {len(procs)}, {[hex(x) for x in set(F) ^ set(procs)][:5]}')
    wrong = [a for a in F if a in procs and (F[a][0], F[a][2]) not in procs[a]]
    expect(not wrong, f'{len(wrong)} functions with another size or name: {[(hex(a), F[a], list(procs[a])[:2]) for a in wrong[:3]]}')
    known = [a for a in A if a in params and '?' not in A[a]]
    wrong = [a for a in known if tuple(A[a]) not in params[a] and len(A[a]) == max(map(len, params[a]))]
    expect(not wrong, f'{len(wrong)} functions with other parameters: {[(hex(a), F[a][2], A[a], list(params[a])[-1:]) for a in wrong[:4]]}')
    names, data = collections.defaultdict(set), collections.defaultdict(set)
    for what, l in [('p', x) for x in lines('--publics', pdb)] + [('g', x) for x in lines('--globals', pdb)]:
        m = re.match(r'\s*\d+ \| (S_\w+) \[size = \d+\] `(.*)`', l)
        if m: last = m.groups(); continue
        m = re.search(r'addr = (\d+):(\d+)', l)
        if not m or not last: continue
        a = rva(*m.groups())
        if a is None: continue
        if last[0] == 'S_PUB32': names[a].add(last[1])
        if last[0] in ('S_GDATA32', 'S_LDATA32'): data[a].add(last[1])
    wrong = [a for a in names if not (set(S[a]) & names[a])]
    expect(not wrong, f'{len(wrong)} of {len(names)} public names: {[(hex(a), S[a][:2], list(names[a])[:2]) for a in wrong[:3]]}')
    wrong = [a for a in data if a not in G]
    expect(not wrong, f'{len(wrong)} of {len(data)} variables missing: {[(hex(a), data[a]) for a in wrong[:3]]}')
    cur = fields = None; lists, udts = collections.defaultdict(list), {}
    for l in lines('--types', pdb):
        m = re.match(r'\s*(0x[0-9A-F]+) \| (LF_\w+) \[size = \d+\](?: `(.*)`)?', l)
        if m: cur = (int(m.group(1), 16), m.group(2), m.group(3)); continue
        if not cur: continue
        if cur[1] == 'LF_FIELDLIST':
            m = re.match(r'\s*- LF_MEMBER \[name = `(.*)`, Type = (0x[0-9A-F]+)[^,]*(?: \(.*\))?, offset = (\d+)', l)
            if m: lists[cur[0]].append((m.group(1), int(m.group(2), 16), int(m.group(3))))
            m = re.match(r'\s*- LF_ENUMERATE \[(.*) = (-?\d+)\]', l)
            if m: lists[cur[0]].append((m.group(1), int(m.group(2))))
            m = re.match(r'\s*- LF_INDEX continuation = (0x[0-9A-F]+)', l)
            if m: lists[cur[0]].append(('->', int(m.group(1), 16)))
        elif cur[1] in ('LF_STRUCTURE', 'LF_CLASS', 'LF_UNION', 'LF_ENUM'):
            m = re.search(r'field list: (0x[0-9A-F]+)', l)
            if m: udts[cur[0]] = [cur, int(m.group(1), 16), 0]
            m = re.search(r'sizeof (\d+)', l)
            if m and cur[0] in udts: udts[cur[0]][2] = int(m.group(1))
    def flat(i, seen=0):
        out = []
        for x in lists[i]: out += flat(x[1], seen + 1) if x[0] == '->' and seen < 50 else [x]
        return out
    wrong, members = [], 0
    for i, ((_, leaf, name), fl, size) in udts.items():
        want = flat(fl); members += len(want)
        t = T.get(i)
        if not t or not t[2] or t[4] != name or (leaf != 'LF_ENUM' and t[1] != size): wrong.append((hex(i), name, size, t)); continue
        if t[3] != i: continue
        have = E[i] if leaf == 'LF_ENUM' else [m for m in M[i] if m[0] not in ('<base>', '__vftable')]
        if leaf == 'LF_ENUM': same = [(n, v & (2**64 - 1)) for n, v in have] == [(n, v & (2**64 - 1)) for n, v in want]
        else: same = [(n, o) for n, _, o in have] == [(n, o) for n, _, o in want] and all(a[1] == b[1] for a, b in zip(have, want))
        if not same: wrong.append((hex(i), name, have[:3], want[:3]))
    expect(len(udts) > 5 and not wrong, f'{len(wrong)} of {len(udts)} types: {wrong[:3]}')
    lost = [i for i, t in T.items() if t[0] in (8, 9, 10) and not t[2]]
    return pdb, r.stdout.strip() + f' | compared {len(procs)} functions, {len(names)} names, {len(data)} variables, {len(known)} parameter lists, {len(udts)} types with {members} members; {len(lost)} only declared', bad
pairs = list(zip(sys.argv[2::2], sys.argv[3::2])); failed = 0
with ThreadPoolExecutor(4) as ex:
    for pdb, text, bad in ex.map(check, pairs):
        print(os.path.basename(pdb), text)
        for b in bad: print('  WRONG', b[:700]); failed += 1
print('pdb check:', len(pairs), 'files,', failed, 'problems'); sys.exit(failed != 0)
