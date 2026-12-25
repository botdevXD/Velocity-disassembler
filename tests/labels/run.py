import collections, os, re, struct, subprocess, sys, tempfile

tool = os.path.abspath(sys.argv[1])
BASE, TEXT, PDATA = 0x180000000, 0x1000, 0x3000
hx = bytes.fromhex
PUSH, POP = hx('534883EC20'), hx('4883C4205BC3')

def body(n): return b''.join(b'\x8B\x41' + bytes([4 * i]) + b'\x01\x41' + bytes([0x40 + 4 * i]) for i in range(n))

funcs, code = {}, bytearray()
def add(name, data):
    while len(code) % 16: code.append(0xCC)
    funcs[name] = (TEXT + len(code), TEXT + len(code) + len(data)); code.extend(data)
def jump(op, size): return op + struct.pack('<i', size)

real = PUSH + hx('81790478563412')
tail = body(3) + POP
add('runs_over', real + jump(b'\x0F\x84', len(tail)) + tail + hx('446935'))
add('after_it', PUSH + body(12) + POP)
proof = hx('C744240811000000' '8B442408' 'A801' '7503' 'E8AABB')
add('hops_over', PUSH + proof + hx('81790478563412') + jump(b'\x0F\x84', len(tail)) + tail + hx('90') + b'\x7C\x20')
add('hopped_into', PUSH + body(12) + POP)
add('by_hand', real + b'\x74' + bytes([len(tail) + -(len(real) + 2 + len(tail)) % 16 + len(PUSH) + 6]) + tail)
add('by_hand_too', PUSH + body(4) + POP)
shared = PUSH + body(5) + POP
add('owns_tail', shared)
here = len(code) + (-len(code) % 16)
start = PUSH + body(2)
add('shares_tail', start + jump(b'\xE9', funcs['owns_tail'][0] - TEXT + 5 + 12 - (here + len(start) + 5)))
add('falls_through', PUSH + hx('85C97403') + body(1)[:3] + body(2) + hx('85D27503') + hx('8B4108') + body(1) + POP)
add('times', PUSH + hx('0F3148C1E2204809D04889C3') + hx('0F3148C1E2204809D04829D8') + POP)
add('asks', PUSH + hx('B9000000004989D0B8010000000FA2') + hx('418908') + hx('33C9B8070000000FA2') + hx('41895804') + hx('33C90F01D0') + hx('41894008') + POP)
add('runs_over_too', real + jump(b'\x0F\x84', len(tail)) + tail + hx('8B05'))
code.extend(b'\xCC' * (-len(code) % 16)); reads_at = len(code)
add('reads_it', PUSH + hx('8B05') + struct.pack('<i', PDATA - (TEXT + reads_at + len(PUSH) + 6)) + POP)
add('calls_system', hx('4C8BD1B8230000000F0585C07802FFC0C3'))
count = {'runs_over': 2 + 2 + 6 + 3, 'after_it': 2 + 24 + 3, 'hops_over': 2 + 4 + 2 + 6 + 3, 'hopped_into': 2 + 24 + 3, 'by_hand': 2 + 2 + 6 + 3 + 6 + 3, 'owns_tail': 2 + 10 + 3, 'shares_tail': 2 + 4 + 1 + 6 + 3}

def dll():
    pdata, unwind = b'', hx('0105020005320130')
    at = PDATA + 12 * len(funcs)
    for a, b in funcs.values(): pdata += struct.pack('<III', a, b, at)
    pdata += unwind
    raw = lambda n: (n + 0x1FF) & ~0x1FF
    h = bytearray(0x400); h[0:2] = b'MZ'; struct.pack_into('<I', h, 60, 0x80); h[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', h, 0x84, 0x8664, 2, 0, 0, 0, 240, 0x2022)
    struct.pack_into('<HBBIIIIIQIIHHHHHHIIIIHHQQQQII', h, 0x98, 0x20B, 14, 0, raw(len(code)), 0, 0, 0, TEXT, BASE, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x4000, 0x400, 0, 3, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    struct.pack_into('<II', h, 0x98 + 112 + 8 * 3, PDATA, 12 * len(funcs))
    struct.pack_into('<8sIIIIIIHHI', h, 0x98 + 240, b'.text', len(code), TEXT, raw(len(code)), 0x400, 0, 0, 0, 0, 0x60000020)
    struct.pack_into('<8sIIIIIIHHI', h, 0x98 + 280, b'.pdata', len(pdata), PDATA, raw(len(pdata)), 0x400 + raw(len(code)), 0, 0, 0, 0, 0x40000040)
    return bytes(h) + bytes(code).ljust(raw(len(code)), b'\0') + pdata.ljust(raw(len(pdata)), b'\0')

class Bytes:
    def __init__(self, path):
        d = open(path, 'rb').read(); pe = struct.unpack_from('<I', d, 0x3C)[0]
        n, size = struct.unpack_from('<H', d, pe + 6)[0], struct.unpack_from('<H', d, pe + 20)[0]
        self.wide = struct.unpack_from('<H', d, pe + 24)[0] == 0x20B
        self.base = struct.unpack_from('<Q', d, pe + 48)[0] if self.wide else struct.unpack_from('<I', d, pe + 52)[0]
        self.mem = bytearray(struct.unpack_from('<I', d, pe + 80)[0] + 16)
        for i in range(n):
            v, va, r, at = struct.unpack_from('<IIII', d, pe + 24 + size + 40 * i + 8)
            part = d[at:at + min(r, max(v, 1))]; self.mem[va:va + len(part)] = part
    def goes(self, va):
        m, q = self.mem, va - self.base
        while m[q] in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF2, 0xF3) or (self.wide and 0x40 <= m[q] <= 0x4F): q += 1
        b = m[q]
        if 0x70 <= b <= 0x7F or b == 0xEB or 0xE0 <= b <= 0xE3: return self.base + q + 2 + struct.unpack_from('<b', m, q + 1)[0]
        if b in (0xE8, 0xE9): return self.base + q + 5 + struct.unpack_from('<i', m, q + 1)[0]
        if b == 0x0F and 0x80 <= m[q + 1] <= 0x8F: return self.base + q + 6 + struct.unpack_from('<i', m, q + 2)[0]
        return None

bad = []
def check(path, tmp):
    asm = os.path.join(tmp, 'out.asm')
    subprocess.run([tool, path, '--export-asm', asm], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=170, check=True)
    image, rows, labels, targets, start = Bytes(path), {}, {}, collections.Counter(), {}
    name = None
    for l in open(asm, encoding='utf-8', errors='replace'):
        m = re.match(r'[^\s:;]*:([0-9A-F]{8,16}) (.*)', l)
        if not m:
            if l.startswith('; ') and not l.startswith(('; =', '; end of', '; Section')): name = l[2:].strip()
            continue
        va, text = int(m[1], 16), m[2]
        if name: start[name] = va; name = None
        code = re.match(r'    ([a-z]\w*) +(.*)|    ([a-z]\w*)$', text)
        if code and code[0].split()[0] not in ('db', 'dw', 'dd', 'dq', 'align', 'text'):
            rows[va] = code[0].split()[0]
        elif re.match(r'\S.*?:(\s+;.*)?$', text): labels[va] = text
    for va, op in rows.items():
        if op[0] == 'j' and (to := image.goes(va)) in rows: targets[to] += 1
    begins = set(start.values())
    lost = [to for to in targets if to not in labels and to not in begins]
    if len(lost) * 500 > len(targets) or (lost and path.endswith('made.dll')): bad.extend(f'{os.path.basename(path)}: nothing names {to:X}, but there is a jump to it' for to in lost)
    refs = 0
    for va, text in labels.items():
        for f, sign, off, kind in re.findall(r' ([^\s;]+?)(?:([+-])([0-9A-F]+))?([jp])(?= |$)', (text.split('CODE XREF:') + [''])[1].split('DATA XREF:')[0]):
            if f not in start: continue
            at = start[f] + (int(off, 16) if off else 0) * (-1 if sign == '-' else 1); to = image.goes(at); refs += 1
            if to != va and not (to is None and rows.get(at) == 'jmp'): bad.append(f'{os.path.basename(path)}: {text.strip()} but {at:X} does not go there')
        if va in rows and va not in targets and 'XREF' not in text and text.startswith('loc_') and path.endswith('made.dll'): bad.append(f'{text} has no reason')
    return rows, labels, refs, len(lost)

with tempfile.TemporaryDirectory() as tmp:
    made = os.path.join(tmp, 'made.dll')
    open(made, 'wb').write(dll())
    rows, labels, refs, _ = check(made, tmp)
    at = {n: BASE + a for n, (a, b) in funcs.items()}
    out = subprocess.run([tool, made, '--funcs', '100'] + [x for n in at for x in ('--decompile', hex(at[n]))], capture_output=True, text=True, errors='replace', timeout=60).stdout
    found = {int(a, 16): int(n) for a, n in re.findall(r'(?m)^ +0x([0-9A-F]{16}) \S+ +\d+ +(\d+)', out)}
    for n, want in count.items():
        if found.get(at[n]) != want: bad.append(f'{n} has {found.get(at[n])} instructions instead of {want}')
    text = lambda n: (re.search(r'(?ms)^[^\n]*\bsub_%X\([^\n]*\)\n\{.*?^\}' % at[n], out) or [''])[0]
    refs_to = subprocess.run([tool, made, '--threads', '1', '--xrefs', hex(BASE + PDATA)], capture_output=True, text=True, errors='replace', timeout=60).stdout
    if not re.search(r'xrefs to \S+ \(0x%X\): 1 ==\n +\w+ +r +sub_%X\+5 ' % (BASE + PDATA, at['reads_it']), refs_to): bad.append('reads_it lost its reference: ' + refs_to[refs_to.find('== xrefs'):].strip())
    for n in ('runs_over', 'hops_over'):
        if 'if' in text(n): bad.append(f'{n} still has its fake jump\n{text(n)}')
    lines = [va for va in labels if at['falls_through'] <= va < BASE + funcs['falls_through'][1]]
    if len(lines) != 2: bad.append(f'falls_through has {len(lines)} labels instead of 2')
    for n, want in {'times': [r'(v\d+) = __rdtsc\(\);\n.*return __rdtsc\(\) - \1;'], 'asks': [r'_RAX = 1;\n +__asm \{ cpuid \}\n +\*\w+ = _RCX;', r'_RAX = 7;\n +_RCX = 0;\n +__asm \{ cpuid \}\n +\w+\[1\] = _RBX;', r'_RCX = 0;\n +__asm \{ xgetbv \}\n +\w+ = _RAX;'],
                    'calls_system': [r'_RAX = 35;\n +__asm \{ syscall \}', r'_RAX']}.items():
        for w in want:
            if not re.search(w, text(n)): bad.append(f'{n} lacks {w}\n{text(n)}')
    print(f'made up: {len(rows)} instructions, {len(labels)} labels, {refs} references')
    for p in sys.argv[2:]:
        rows, labels, refs, never = check(os.path.abspath(p), tmp)
        print(f'{os.path.basename(p)}: {len(rows)} instructions, {len(labels)} labels, {refs} references, {never} targets of jumps that never happen')
for b in bad[:20]: print('  ' + b)
print(f'labels check: {len(bad)} problems')
sys.exit(bool(bad))
