import os, re, struct, subprocess, sys, tempfile

tool = os.path.abspath(sys.argv[1])
MB = 1 << 20

def wide(s): return s.encode('utf-16le') + b'\0\0'

def dll(data):
    up = lambda n, a: (n + a - 1) // a * a
    h = bytearray(0x400); h[0:2] = b'MZ'; struct.pack_into('<I', h, 60, 0x80); h[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', h, 0x84, 0x8664, 2, 0, 0, 0, 240, 0x2022)
    struct.pack_into('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', h, 0x98, 0x20B, 14, 0, 0x200, 0, 0, 0, 0x1000, 0x180000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000 + up(len(data), 0x1000), 0x400, 0, 3, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    struct.pack_into('<8sIIIIIIHHI', h, 0x98 + 240, b'.text', 16, 0x1000, 0x200, 0x400, 0, 0, 0, 0, 0x60000020)
    struct.pack_into('<8sIIIIIIHHI', h, 0x98 + 280, b'.rdata', len(data), 0x2000, up(len(data), 0x200), 0x600, 0, 0, 0, 0, 0x40000040)
    return bytes(h) + b'\xC3'.ljust(0x200, b'\xCC') + data.ljust(up(len(data), 0x200), b'\0')

cases = {
    'right behind a narrow one': (b'alpha\0' + wide('Bravo'), ['alpha', 'Bravo']),
    'behind a padding byte': (b'alpha\0\0\0' + wide('Bravo'), ['alpha', 'Bravo']),
    'behind a short narrow one': (b'\1\2\3\4wil\0' + wide('std::exception'), ['std::exception']),
    'behind a byte that looks like text': (b'\1\2\3\4\1\2\3?' + wide('Windows'), ['Windows']),
    'behind three of them': (b'\1\2\3\4\1m{x' + wide('Windows'), ['Windows']),
    'two wide ones': (wide('first') + wide('second'), ['first', 'second']),
    'narrow behind wide': (wide('Windows') + b'alpha\0', ['Windows', 'alpha']),
    'long narrow one at an odd place': (b'\1\2\3abcdefghi\0' + wide('Bravo'), ['abcdefghi', 'Bravo']),
}
for before in range(1, 13):
    cases[f'{before} bytes before the border'] = (b'\0' * (MB - before) + b'alpha\0' + wide('Bravo'), ['alpha', 'Bravo'])
    if not before % 2: cases[f'wide, {before} bytes before the border'] = (b'\0' * (MB - before) + wide('Windows'), ['Windows'])

def strings(path):
    out = subprocess.run([tool, path, '--strings', '', '999999999'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=170).stdout.decode('latin1')
    return [(int(a, 16), k, int(n), t.rstrip('\r')) for a, k, n, t in re.findall(r'(?m)^  \S*?:([0-9A-F]{8,16}) ([AW]) +(\d+)  (.*)$', out)]

def shown(path, find):
    out = subprocess.run([tool, path, '--strings', find, '99'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60).stdout.decode('latin1')
    return [t.rstrip('\r') for t in re.findall(r'(?m)^  \S*?:[0-9A-F]{8,16} [AW] +\d+  (.*)$', out)]

bad = []
with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, 'made.dll')
    for name, (data, want) in cases.items():
        open(path, 'wb').write(dll(data))
        got = [t for a, k, n, t in strings(path) if a >= 0x180002000]
        if got != want: bad.append(f'{name}: {got} instead of {want}')
    table, folder, lines = r'{\"type\":\"table\",\"cat\":%d,\"size\":%d', r'C:\\temp\\new', r'one\ntwo'
    open(path, 'wb').write(dll(b'{"type":"table","cat":%d,"size":%d\0' + b'\0' * 5 + wide('C:\\temp\\new') + b'one\ntwo\0other\0'))
    finds = {table: [table], '{"type":"table"': [table], f'"{table}"': [table], f'"{table}",0': [table], '"{\\"type\\":..."': [table], '"TYPE': [table], folder: [folder], 'c:\\temp\\new': [folder],
             f'L"{folder}"': [folder], lines: [lines], r'e\nt': [lines], 'other': ['other'], '"other"': ['other'], 'nothing': [], '': [table, folder, lines, 'other']}
    for find, want in finds.items():
        if (got := [t for t in shown(path, find) if t in (table, folder, lines, 'other')]) != want: bad.append(f'looking for {find}: {got} instead of {want}')
for p in sys.argv[2:]:
    end, count = 0, 0
    for at, kind, size, text in strings(os.path.abspath(p)):
        if at < end: bad.append(f'{os.path.basename(p)}: {text} at {at:X} is inside of another string')
        end, count = max(end, at + size * (2 if kind == 'W' else 1)), count + 1
    print(f'{os.path.basename(p)}: {count} strings')
for b in bad[:20]: print('  ' + b)
print(f'strings check: {len(cases) + len(finds)} cases, {len(bad)} problems')
sys.exit(bool(bad))
