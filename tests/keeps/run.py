import os, random, re, struct, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

MARK = 0x5A100000

def program(seed, functions):
    r, n, out = random.Random(seed), 0, ['volatile int g; volatile int h;', '#ifdef __cplusplus', 'extern "C" {', '#endif']
    def mark():
        nonlocal n
        n += 1
        return f'g = {MARK + n * 11};'
    def value(): return r.choice(['a', 'b', 'c', 'h', 'a + b', 'b ^ c', '(a >> 3)', '(c & 15)', 'a * 3', '(b & 7)', 'i'])
    def test():
        x = r.choice(['a', 'b', 'c', 'h', 'a + b', '(b ^ c)', '(a >> 3)', '(c & 15)', '(b & 7)'])
        if '&' in x: return f'{x} {r.choice(["<", ">", "==", "!="])} {r.choice(["1", "3", "5"])}'
        return f'{x} {r.choice(["<", ">", "==", "!=", ">=", "<="])} {r.choice(["0", "1", "5", "7", "100", "-1"] + [y for y in ("a", "b", "c", "h") if y not in x])}'
    def block(depth, loop):
        rows = [mark()]
        for _ in range(r.randrange(1, 4)):
            k = r.randrange(12) if depth else 11
            if k < 3: rows.append(f'if ({test()}) {{ {block(depth - 1, loop)} }}' + (f' else {{ {block(depth - 1, loop)} }}' if r.random() < .5 else ''))
            elif k < 4: rows.append(f'if ({test()} {r.choice(["&&", "||"])} {test()}) {{ {block(depth - 1, loop)} }}')
            elif k < 5: rows.append(f'for (i = 0; i < {r.choice(["a", "10", "c"])}; ++i) {{ {block(depth - 1, True)} }}')
            elif k < 6: rows.append(f'do {{ {block(depth - 1, True)} ++b; }} while ({test()});')
            elif k < 9:
                size, first = r.randrange(4, 40), r.choice([0, 0, 1, 10, -3])
                cases = ''.join(f'case {first + q}: {mark()} {r.choice(["break;", "break;", "break;", "return a;", ""])} ' for q in range(size) if r.random() < .9)
                rows.append(f'switch ({r.choice(["a", "b", "c", "h", "a - b"])}) {{ {cases} default: {mark()} }}')
            elif k < 10: rows.append(f'if ({test()}) {{ {mark()} return {value()}; }}')
            elif k < 11 and loop: rows.append(f'if ({test()}) {{ {mark()} {r.choice(["break;", "continue;"])} }}')
            else: rows.append(r.choice(['a += b;', 'c = a - 1;', 'b = h;', 'if (h) c = 0;', 'a ^= c << 2;']))
        return ' '.join(rows)
    for f in range(functions):
        out.append(f'__declspec(dllexport) int f{f}(int a, int b, int c) {{ int i = 0; {block(3, False)} g = {MARK + 5 + f * 11 + 9000000}; return a + b + c + i; }}')
    return '\n'.join(out + ['#ifdef __cplusplus', '}', '#endif'])

def check(tool, name, compiler, env, flags, source, tmp):
    folder = os.path.join(tmp, name); os.makedirs(folder)
    r = subprocess.run([compiler, '/nologo', '/LD', *flags, source, '/Fe:x.dll', '/link', '/DEBUG:NONE'], cwd=folder, env=env, capture_output=True, text=True, errors='replace')
    path = os.path.join(folder, 'x.dll')
    if r.returncode: return name, 0, [], (r.stdout + r.stderr)[-300:]
    data = b''
    for wait in range(40):
        try:
            with open(path, 'rb') as f: data = f.read()
            break
        except PermissionError: time.sleep(.25)
        except FileNotFoundError: break
    if not data or not os.path.exists(path): return name, 0, [], 'skipped, the antivirus took the file away'
    head = struct.unpack_from('<I', data, 60)[0]
    count, extra = struct.unpack_from('<H', data, head + 6)[0], struct.unpack_from('<H', data, head + 20)[0]
    parts = []
    for i in range(count):
        size, at, flags = struct.unpack_from('<16xII12xI', data, head + 24 + extra + 40 * i)
        if flags & 0x20000000: parts.append(data[at:at + size])
    data = b''.join(parts)
    known = set(re.findall(rb'(?s)(?=(..[\x10-\x9A]\x5A))', data))
    there = {v for v in (struct.unpack('<I', k)[0] for k in known) if (v - MARK) % 11 in (0, 5) and MARK < v < MARK + 20000000}
    with open(source) as f: used = set(map(int, re.findall(r'g = (\d+);', f.read())))
    text = subprocess.run([tool, path, '--decompile-exports'], capture_output=True, text=True, errors='replace').stdout
    shown = set(map(int, re.findall(r'\b(\d{10})\b', text))) | {int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{7,8})\b', text)}
    return name, len(there & used), sorted((there & used) - shown), ''

if __name__ == '__main__':
    tool, compilers = os.path.abspath(sys.argv[1]), sys.argv[3:]
    count, bad = int(sys.argv[2]), 0
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        jobs = []
        for seed in range(1, count + 1):
            source = os.path.join(tmp, f's{seed}.c')
            with open(source, 'w') as f: f.write(program(seed, 40))
            for c in compilers:
                for opt in ('/Od', '/O2', '/O1'): jobs.append((tool, f'{os.path.basename(c)[:-4]}_{len(jobs)}_{seed}{opt[1:]}', c, None, [opt], source, tmp))
        with ThreadPoolExecutor(6) as ex:
            for name, marks, lost, why in ex.map(lambda j: check(*j), jobs):
                bad += bool(lost or (why and not why.startswith('skipped')) or not (marks or why))
                if lost or why: print(name, f'{len(lost)} of {marks} blocks are missing', [hex(x) for x in lost[:6]], why)
                else: print(name, marks, 'blocks, all there')
    print('keeps check:', bad, 'problems'); sys.exit(bad != 0)
