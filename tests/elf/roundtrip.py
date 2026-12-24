import os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
here = os.path.dirname(os.path.abspath(__file__))
common = os.path.join(here, '..', 'roundtrip')
velocity_dism, work, flags = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3:] or ['-O2']
os.makedirs(work, exist_ok=True)
def run(*cmd, **k): return subprocess.run(cmd, cwd=work, capture_output=True, text=True, errors='replace', timeout=100, **k)
src = os.path.join(common, 'subject.c')
unclear = {'t_local', 't_byval', 't_buffer', 't_zeros'} | ({'t_raw'} if '-m32' in sys.argv else set()) | ({'t_itoa'} if '-O3' in sys.argv else set())
names = [n for n in dict.fromkeys(re.findall(r'(\bt_\w+)\(', open(src).read())) if n not in unclear]
narrow = '-m32' in flags
own = os.path.join(here, 'linux32')
free = ['-ffreestanding', '-nostdinc', '-I', own, '-isystem', run('gcc', '-print-file-name=include').stdout.strip()] if narrow else []
bare = ['-nostdlib', '-Wl,--hash-style=sysv'] if narrow else []
r = run('gcc', *flags, *free, *bare, '-w', '-shared', '-fPIC', '-s', '-fvisibility=hidden', src, *([os.path.join(own, 'guard.c'), '-lgcc'] if narrow else []), '-o', 'subject.so')
if r.returncode: sys.exit(r.stderr)
r = run(velocity_dism, 'subject.so', '--decompile-exports')
text = r.stdout[r.stdout.index('// args'):] if '// args' in r.stdout else ''
open(os.path.join(work, 'raw.txt'), 'w').write(r.stdout + r.stderr)
funcs = {}
for f in re.split(r'(?m)^// args[^\n]*\n', text)[1:]:
    f = re.sub(r'@<\w+(?::\w+)?>', '', f).replace('(__m128i)0LL', '_mm_setzero_si128()').replace('(__m128)0LL', '_mm_setzero_ps()').replace('(__m128d)0LL', '_mm_setzero_pd()')
    f = re.sub(r'\((__m128[di]?) \*\)', r'(\1_u *)', f)
    m = re.search(r'\b(\w+)\(', f)
    if m and (m.group(1) in names or m.group(1).startswith('sub_')): funcs[m.group(1)] = f
glob = {}
for f in funcs.values():
    for kind, va in re.findall(r'\b(byte|word|dword|qword|xmmword|unk|off|flt|dbl)_([0-9A-F]+)\b', f): glob.setdefault(int(va, 16), set()).add(kind)
plain = {n: re.sub(r'\b(?:mem|str)\w+\([^;]*\)', lambda m: m.group(0).replace('dword_', '&dword_').replace('qword_', '&qword_').replace('byte_', '&byte_'), f) for n, f in funcs.items()}
def proto(f): return re.search(r'(?m)^(?!//)(.*\))$', f).group(1)
def unit(names_):
    s = '#include "%s"\nextern _BYTE* g_delta;\n' % os.path.join(common, 'defs.h')
    for va, kinds in sorted(glob.items()):
        for k in kinds:
            t = {'byte': '_BYTE', 'unk': '_BYTE', 'word': '_WORD', 'dword': '_DWORD', 'qword': '__int64', 'off': '__int64', 'xmmword': '_OWORD', 'flt': 'float', 'dbl': 'double'}[k]
            arr = any(re.search(r'(?<!&)(?<!\(int\))(?<! \*\))\b%s_%X\b(?!\[)' % (k, va), f) is None for f in plain.values() if '%s_%X' % (k, va) in f)
            s += f'#define {k}_{va:X} (*({t}{"(*)[4096]" if arr else "*"})(g_delta + 0x{va:X}))\n'
    for n in names_: s += proto(funcs[n]).replace(n + '(', 'D_' + n + '(') + ';\n'
    return s
options = (['-m32', '-fno-pic', '-fno-stack-protector', '-mfpmath=387', *free] if narrow else []) + ['-O0', '-w', '-fpermissive', '-fno-strict-aliasing', '-flax-vector-conversions', '-msse4.1', '-mavx2', '-I', os.path.join(here, 'linux')]
def build(n):
    refs = [m for m in funcs if re.search(r'\b%s\(' % m, funcs[n])]
    body = funcs[n]
    for m in funcs: body = re.sub(r'\b%s\b' % m, 'D_' + m, body)
    for t, v in re.findall(r'(?m)^  (__m128[di]?|__int128) (\w+);(?: //.*)?$', body):
        zero = {'__m128': '_mm_setzero_ps()', '__m128d': '_mm_setzero_pd()'}.get(t, '_mm_setzero_si128()')
        body = re.sub(r'\b%s = 0(LL)?;' % v, f'{v} = {zero};', body)
    body = re.sub(r'(?m)^(\s+\*?\(?\(_OWORD \*\)[^=\n]*|\s+\*\(_OWORD \*\)[^=\n]*) = 0;', r'\1 = _mm_setzero_si128();', body)
    used = {m for m in funcs if re.search(r'\bD_%s\b' % m, body)} | {n}
    open(os.path.join(work, f'd_{n}.c'), 'w').write(unit(sorted(used)) + body)
    c = run('gcc', '-c', *options, f'd_{n}.c', '-o', f'd_{n}.o')
    m = re.search(r'd_\w+\.c:(\d+):\d+: (?:error|note): ([^\n]*)', c.stderr) if c.returncode else None
    return n, f'line {m.group(1)}: {m.group(2)} | ' + open(os.path.join(work, f'd_{n}.c')).read().splitlines()[int(m.group(1)) - 1].strip() if m else c.stderr[:200] if c.returncode else ''
with ThreadPoolExecutor(8) as pool: errors = {n: e for n, e in pool.map(build, funcs) if e}
good = set(funcs) - set(errors)
while True:
    lost = {n for n in good if any((m in funcs and m not in good) or (m.startswith('sub_') and m not in funcs) for m in re.findall(r'\b(\w+)\b', funcs[n]))}
    if not lost: break
    good -= lost
for n in names:
    if n not in funcs: print(f'  {n:10} IS NOT DECOMPILED')
    elif n not in good: print(f'  {n:10} DOES NOT COMPILE: ' + errors.get(n, 'uses something that does not compile'))
base = int(re.search(r'image base\s*: 0x([0-9A-F]+)', r.stdout).group(1), 16)
with open(os.path.join(work, 'names.inc'), 'w') as f:
    f.write('extern "C" {\nunsigned char* g_delta;\n' + ''.join(f'void D_{n}(void);\n' for n in sorted(good) if n.startswith('t_')) + '}\n')
    f.write('static void* find(const char* n) {\n' + ''.join(f'  if (!strcmp(n, "{n}")) return (void*)&D_{n};\n' for n in sorted(good) if n.startswith('t_')) + '  return nullptr;\n}\n#define D(n) find(#n)\n')
    f.write(f'static const unsigned long long kBase = 0x{base:X}ull;\n')
objects = [f'd_{n}.o' for n in sorted(good)]
if narrow:
    c = run('gcc', '-m32', '-O1', '-w', '-fno-pic', '-fno-stack-protector', '-ffreestanding', '-c', os.path.join(own, 'tiny.c'), '-idirafter', '/usr/include', '-o', 'tiny.o')
    if c.returncode: sys.exit(c.stderr[:3000])
    c = run('g++', '-m32', '-O1', '-w', '-std=c++17', '-fpermissive', '-fno-pic', '-no-pie', '-fno-stack-protector', '-fno-exceptions', '-fno-rtti', '-fno-threadsafe-statics', '-mstackrealign', *free, '-I.', '-nostdlib', '-static', os.path.join(common, 'check.cpp'), *objects, 'tiny.o', '-lgcc', '-o', 'check')
else: c = run('g++', '-O1', '-w', '-std=c++17', '-fpermissive', '-I.', '-I', os.path.join(here, 'linux'), os.path.join(common, 'check.cpp'), *objects, '-o', 'check')
if c.returncode: sys.exit(c.stderr[:3000])
r = run('./check', './subject.so')
print(' '.join(flags) + ':\n' + r.stdout + (f'check exit {r.returncode}' if r.returncode not in (0, 1) else ''))
print('gotos: %d' % sum(len(re.findall(r'\bgoto\b', funcs[n])) for n in funcs if n.startswith('t_')))
sys.exit(r.returncode != 0 or bool(errors))
