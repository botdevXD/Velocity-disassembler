import difflib, os, struct, subprocess, sys

cli, work, files = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3:]
os.makedirs(work, exist_ok=True)

def dumped(data):
    data = bytearray(data)
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    count, optional = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
    changed = 0
    for i in range(count):
        at = pe + 24 + optional + 40 * i
        if data[at:at + 8].rstrip(b'\0') == b'.rdata':
            struct.pack_into('<I', data, at + 36, 0x60000060)
            changed += 1
    return bytes(data), changed

def pseudocode(path):
    out = path + '.c'
    r = subprocess.run([cli, path, '--export-c', out], capture_output=True, text=True, errors='replace')
    if r.returncode or not os.path.exists(out): sys.exit(f'{path}: {r.stderr[-300:]}')
    with open(out, encoding='utf-8', errors='replace') as f: return [l for l in f.read().splitlines() if not l.startswith('// image:')]

bad = 0
for i, f in enumerate(files):
    with open(f, 'rb') as h: data = h.read()
    other, changed = dumped(data)
    if not changed: print(f'{f}: no .rdata, skipped'); continue
    both = []
    for name, bytes_ in (('plain', data), ('dump', other)):
        path = os.path.join(work, f'{i}_{name}.dll')
        with open(path, 'wb') as h: h.write(bytes_)
        both.append(pseudocode(path))
    diff = [l for l in difflib.unified_diff(*both, 'plain', 'dump', n=1, lineterm='')]
    tries = sum(l.strip() in ('try', '__try') for l in both[0])
    print(f'{f}: {len(both[0])} lines, {tries} try blocks, {"the same" if not diff else "DIFFERENT"}')
    if diff: print('\n'.join(diff[:20]))
    bad += bool(diff)
print(f'dumps check: {bad} problems')
sys.exit(bad != 0)
