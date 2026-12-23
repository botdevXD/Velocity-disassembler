import collections, os, random, re, struct, subprocess, sys, tempfile

tool = os.path.abspath(sys.argv[1])
BASE = 0x180001000
REGS = [0, 1, 2, 6, 7]

def make(blocks, seed, fakes):
    r, noise, out, starts, jumps, made = random.Random(seed), random.Random(seed + 1), bytearray(), [], [], []
    out += b'\x55\x53\x56\x57\x48\x81\xEC' + struct.pack('<I', 0x2000) + b'\x48\x8D\xAC\x24\x80\x00\x00\x00\x48\x89\xCB'
    slot = lambda: 0x100 + 8 * r.randrange(300)
    def fake():
        nonlocal out
        kind, size = r.choice(['parity', 'compare', 'product', 'bits', 'stepping']), r.choice([2, 3, 3, 3, 6, 7, 11])
        junk = bytes(noise.randrange(256) for _ in range(size))
        if kind == 'parity':
            v = r.getrandbits(32); jump = 0x75 if v & 1 else 0x74
            out += b'\xC7\x85' + struct.pack('<iI', 0x13A0, v) + b'\x8B\x85' + struct.pack('<i', 0x13A0) + b'\x83\xE0\x01'
        elif kind == 'compare':
            v, w = r.getrandbits(32), r.getrandbits(31); jump = 0x77 if v > w else 0x76
            out += b'\xC7\x85' + struct.pack('<iI', 0x13B0, v) + b'\x81\xBD' + struct.pack('<iI', 0x13B0, w)
        elif kind == 'product':
            jump = 0x74; out += b'\xB8' + struct.pack('<I', r.getrandbits(31) * 2) + b'\x69\xC0' + struct.pack('<I', r.getrandbits(31) | 1) + b'\xA8\x01'
        elif kind == 'bits':
            jump = 0x75; out += b'\x8B\x85' + struct.pack('<i', slot()) + b'\x0D\x10\x00\x00\x00\xA8\x10'
        else:
            jump = 0x74; out += b'\x9C\x58\xA9\x00\x01\x00\x00'
        if fakes: made.append((BASE + len(out), kind)); out += bytes([jump, size]) + junk
    for b in range(blocks):
        starts.append(len(out))
        for _ in range(r.randrange(6, 16)):
            k, a, c = r.randrange(9), r.choice(REGS), r.choice(REGS)
            if k < 3: out += b'\x8B' + bytes([0x85 | a << 3]) + struct.pack('<i', slot())
            elif k < 5: out += b'\x89' + bytes([0x85 | a << 3]) + struct.pack('<i', slot())
            elif k == 5: out += b'\x01' + bytes([0xC0 | a << 3 | c])
            elif k == 6: out += b'\x31' + bytes([0xC0 | a << 3 | c])
            elif k == 7: out += b'\x69' + bytes([0xC0 | a << 3 | c]) + struct.pack('<I', r.getrandbits(31))
            else: out += b'\x8B' + bytes([0x43 | a << 3, r.randrange(16) * 4])
            if r.random() < .03: fake()
        to = min(blocks - 1, b + r.randrange(1, 12)) if r.random() < .93 else max(0, b - r.randrange(1, 20))
        out += b'\x85' + bytes([0xC0 | r.choice(REGS) * 9]) + b'\x0F' + bytes([r.choice([0x84, 0x85, 0x88, 0x8E])])
        jumps.append((len(out), to)); out += bytes(4)
    for at, to in jumps: struct.pack_into('<i', out, at, starts[to] - at - 4)
    return bytes(out + b'\x48\x81\xC4' + struct.pack('<I', 0x2000) + b'\x5F\x5E\x5B\x5D\xC3'), made

def dll(code):
    size, raw = (len(code) + 0xFFF) & ~0xFFF, (len(code) + 0x1FF) & ~0x1FF
    h = bytearray(0x200); h[0:2] = b'MZ'; struct.pack_into('<I', h, 60, 0x80); h[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', h, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x2022)
    struct.pack_into('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', h, 0x98, 0x20B, 14, 0, raw, 0, 0, 0x1000, 0x1000, 0x180000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x1000 + size, 0x200, 0, 3, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    struct.pack_into('<8sIIIIIIHHI', h, 0x98 + 240, b'.text', len(code), 0x1000, raw, 0x200, 0, 0, 0, 0, 0x60000020)
    return bytes(h) + code + bytes(raw - len(code))

def lines(text):
    text = text[text.index('// args'):]
    rows = [re.sub(r'\bv\d+\b|LABEL_\d+', 'x', l.strip()) for l in text.splitlines()]
    return collections.Counter(l for l in rows if l and '__readeflags' not in l and not re.match(r'(unsigned )?\w+ \*?\*?x;', l))

bad = 0
with tempfile.TemporaryDirectory() as tmp:
    for blocks, seed in ((60, 1), (300, 5), (300, 6), (1500, 7)):
        texts = []
        for fakes in (False, True):
            code, made = make(blocks, seed, fakes); path = os.path.join(tmp, f'{blocks}_{seed}_{fakes}.dll')
            with open(path, 'wb') as f: f.write(dll(code))
            texts.append(subprocess.run([tool, path, '--decompile', hex(BASE)], capture_output=True, text=True, errors='replace').stdout)
        listing = subprocess.run([tool, path, '--disasm', hex(BASE)], capture_output=True, text=True, errors='replace').stdout.splitlines()
        kinds, left = dict(made), collections.Counter()
        for row, after in zip(listing, listing[1:]):
            m = re.match(r'\s+0x([0-9A-F]+)\s+j', row)
            if m and int(m[1], 16) in kinds and '->' in after and len(after.split()) > 2: left[kinds[int(m[1], 16)]] += 1
        proven = sum(n for k, n in left.items() if k != 'stepping')
        clean, fake = map(lines, texts); other = sum((fake - clean).values()) / max(1, sum(clean.values()))
        ok = made and not proven and left['stepping'] <= len(made) / 20 and other < .05
        bad += not ok
        print(f'{blocks} blocks, {len(made)} fake jumps, {sum(left.values())} left, {other:.1%} of the pseudocode differs from the function without them' + ('' if ok else '  FAILED'))
print('fakes check:', bad, 'problems'); sys.exit(bad != 0)
