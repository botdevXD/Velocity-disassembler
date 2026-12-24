import json, os, re, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
velocity_dism, arch, work = os.path.abspath(sys.argv[1]), sys.argv[2], os.path.abspath(sys.argv[3])
pdb, basic, gs = (o in sys.argv[4:] for o in ("pdb", "basic", "gs"))
os.makedirs(work, exist_ok=True)
cache = os.path.join(work, 'env.json')
if os.path.exists(cache): env = json.load(open(cache))
else:
    vswhere = os.path.join(os.environ['ProgramFiles(x86)'], 'Microsoft Visual Studio', 'Installer', 'vswhere.exe')
    vs = subprocess.check_output([vswhere, '-latest', '-prerelease', '-products', '*', '-property', 'installationPath'], text=True).strip()
    envs = subprocess.check_output(f'"{vs}\\VC\\Auxiliary\\Build\\vcvarsall.bat" {"x64" if arch == "x64" else "x64_x86"} >nul 2>nul && set', shell=True, text=True, errors='replace')
    env = dict(l.split('=', 1) for l in envs.splitlines() if '=' in l)
    json.dump(env, open(cache, 'w'))
def run(cmd, **k): return subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, errors='replace', timeout=100, **k)
def cl(args):
    r = run('cl /nologo ' + args, shell=True)
    return r.returncode, r.stdout + r.stderr
src = os.path.join(here, 'subject.c')
names = re.findall(r'(\bt_\w+)\(', open(src).read()); names = list(dict.fromkeys(names))
odd = arch == 'x64' and not basic
if odd:
    r = run(['ml64', '/nologo', '/c', '/Foodd.obj', os.path.join(here, 'odd.asm')], shell=True)
    if r.returncode: sys.exit(r.stdout + r.stderr)
    names.append('t_odd')
rc, out = cl(f'/O2 {"/GS" if gs else "/GS-"} /LD /MT {"/Zi" if pdb else ""} "{src}" {"odd.obj" if odd else ""} /Fe:subject.dll' + (' /link' if pdb or odd else '') + (' /EXPORT:t_odd' if odd else '') + (' /DEBUG /OPT:REF,ICF' if pdb else ''))
if rc: sys.exit(out)
r = run([velocity_dism, 'subject.dll', '--decompile-exports'] + (['--pdb', 'subject.pdb'] if pdb else []))
text = r.stdout[r.stdout.index('// args'):] if '// args' in r.stdout else ''
open(os.path.join(work, 'raw.txt'), 'w').write(r.stdout + r.stderr)
funcs = {}
for f in re.split(r'(?m)^// args[^\n]*\n', text)[1:]:
    f = re.sub(r'\((__m128[di]?)\)(xmmword_\w+)', r'*(\1 *)&\2', f)
    f = f.replace('(__m128i)0LL', '_mm_setzero_si128()').replace('(__m128)0LL', '_mm_setzero_ps()').replace('(__m128d)0LL', '_mm_setzero_pd()')
    m = re.search(r'\b(\w+)\(', f)
    if m and m.group(1) not in ('memset', 'memmove', 'memcpy', 'memcmp', 'strlen', 'strcpy', 'wcscpy'): funcs[m.group(1)] = f
for n, texts in {'t_text': ['strcpy(', '"SignalingOperation"', '"placeId"', 'qmemcpy(', '"}}\\n", 3', '"after a number"', '"no end here at all, it goes on", 30', 'wcscpy(', 'L"wide text"'],
                 't_again': ['"false"', '"ore"', '"Experimental")'], 't_buffer': ['"BodyTypeScale"', '"in the middle", 13'], 't_copies': ['memcpy(' if pdb else 'memmove(', 'memset(']}.items():
    lost = [t for t in texts if t not in funcs.get(n, '')]
    if lost: print(f'  {n:10} IS MISSING ' + ' and '.join(lost))
glob = {}
for f in funcs.values():
    for kind, va in re.findall(r'\b(byte|word|dword|qword|xmmword|unk|off|flt|dbl)_([0-9A-F]+)\b', f): glob.setdefault(int(va, 16), set()).add(kind)
named = {}
types = ''
if pdb:
    dump = os.path.join(os.path.dirname(velocity_dism), 'pdb_dump.exe')
    run([dump, 'subject.dll', 'subject.pdb', 'pdb.txt'])
    base = int(re.search(r'image base\s*: 0x([0-9A-F]+)', r.stdout).group(1), 16)
    listing = open(os.path.join(work, 'pdb.txt'), errors='replace').read()
    for rva, name in re.findall(r'(?m)^G ([0-9A-F]+) [0-9A-F]+ (.+)$', listing) + re.findall(r'(?m)^S ([0-9A-F]+) (.+)$', listing): named.setdefault(name, base + int(rva, 16))
    types = '#define TO_PAIR(x) (*(Pair*)&(int){(int)(x)})\n' + '\n'.join(l for l in open(src).read().splitlines() if l.startswith('typedef')) + '\n'
def proto(f): return re.search(r'(?m)^(?!//)(.*\))$', f).group(1)
kinds_ = {n: t for n, t in {'g_calls': 'int *', 'g_seen': 'u8 (*)[64]', 'g_body': 'Body *', 'g_path': 'Vec (*)[8]', 'g_k': 'const int (*)[8]', 'g_text': 'char (*)[64]'}.items() if n in named}
def unit(names_):
    s = '#include "%s"\n' % os.path.join(here, 'defs.h').replace('\\', '/')
    s += 'extern _BYTE* g_delta;\n' + types
    for name, t in kinds_.items(): s += f'#define {name} (*({t})(g_delta + 0x{named[name]:X}))\n'
    for va, kinds in sorted(glob.items()):
        for k in kinds:
            t = {'byte': '_BYTE', 'unk': '_BYTE', 'word': '_WORD', 'dword': '_DWORD', 'qword': '__int64', 'off': '__int64', 'xmmword': '_OWORD', 'flt': 'float', 'dbl': 'double'}[k]
            arr = any(re.search(r'\b%s_%X\[' % (k, va), funcs[n]) for n in names_)
            s += f'#define {k}_{va:X} (*({t}{"(*)[4096]" if arr else "*"})(g_delta + 0x{va:X}))\n'
    for n in names_: s += proto(funcs[n]).replace(n + '(', 'D_' + n + '(') + ';\n'
    return s
for n in funcs:
    refs = [m for m in funcs if re.search(r'\b%s\(' % m, funcs[n])]
    body = funcs[n]
    for m in refs: body = re.sub(r'\b%s\(' % m, 'D_' + m + '(', body)
    for t, v in re.findall(r'(?m)^  (__m128[di]?|__int128) (\w+);(?: //.*)?$', body):
        zero = {'__m128': '_mm_setzero_ps()', '__m128d': '_mm_setzero_pd()'}.get(t, '_mm_setzero_si128()')
        body = re.sub(r'\b%s = 0(LL)?;' % v, f'{v} = {zero};', body)
    body = re.sub(r'(?m)^(\s+\*?\(?\(_OWORD \*\)[^=\n]*|\s+\*\(_OWORD \*\)[^=\n]*) = 0;', r'\1 = _mm_setzero_si128();', body)
    for v in re.findall(r'__m128 (a\d+)(?=[,)][^\n]*$)', body.split('\n{')[0], re.M):
        body = re.sub(r'__m128 %s\b' % v, f'float {v}_', body, count=1).replace('\n{\n', f'\n{{\n  __m128 {v} = _mm_set_ss({v}_);\n', 1)
        funcs[n] = re.sub(r'__m128 %s\b' % v, f'float {v}_', funcs[n], count=1)
    body = re.sub(r'\(Pair\)(\w+\b(?!\())', r'TO_PAIR(\1)', body).replace('(Pair)(', 'TO_PAIR(')
    body = re.sub(r'\b(Vec|Pair)\{', r'(\1){', body)
    body = unit(sorted({*refs, n})) + body
    p = os.path.join(work, f'd_{n}.c')
    open(p, 'w').write(body)
_, log = cl('/MP6 /c /Od /GS- /TC ' + ' '.join(f'd_{n}.c' for n in funcs))
errors = {}
for m in re.finditer(r'd_(\w+)\.c\((\d+)\): (?:fatal )?error ([^\n]*)', log): errors.setdefault(m.group(1), f'line {m.group(2)}: {m.group(3)}')
good = set(funcs) - set(errors)
if basic: good -= {'t_move', 't_body', 't_chain', 't_local', 't_byval', 't_statics', 'spin', 'byval'}
if not pdb: good -= {'t_local', 't_byval', 't_buffer', 't_zeros'}
while True:
    lost = {n for n in good if any(m in funcs and m not in good for m in re.findall(r'\b(\w+)\(', funcs[n])) or
            any(re.match(r'sub_', m) and m not in funcs for m in re.findall(r'\b(\w+)\(', funcs[n]))}
    if not lost: break
    good -= lost
for n in funcs:
    if n not in good and n.startswith('t_') and (n in errors or not basic) and (pdb or n not in ('t_local', 't_byval', 't_buffer', 't_zeros')): print(f'  {n:10} DOES NOT COMPILE: ' + errors.get(n, 'uses something that does not compile'))
base = int(re.search(r'image base\s*: 0x([0-9A-F]+)', r.stdout).group(1), 16)
with open(os.path.join(work, 'names.inc'), 'w') as f:
    f.write('extern "C" {\nunsigned char* g_delta;\n' + ''.join(f'void D_{n}(void);\n' for n in sorted(good) if n.startswith('t_')) + '}\n')
    f.write('static void* find(const char* n) {\n' + ''.join(f'  if (!strcmp(n, "{n}")) return (void*)&D_{n};\n' for n in sorted(good) if n.startswith('t_')) + '  return nullptr;\n}\n#define D(n) find(#n)\n')
    f.write(f'static const unsigned long long kBase = 0x{base:X}ull;\n')
rc, out = cl(f'/O2 /EHa- /MT /std:c++17 /I. "{os.path.join(here, "check.cpp")}" ' + ' '.join(f'd_{n}.obj' for n in sorted(good)) + ' /Fe:check.exe')
if rc: sys.exit(out)
r = run([os.path.join(work, 'check.exe'), 'subject.dll'])
print(arch + ':\n' + r.stdout + (f'check.exe exit {r.returncode}' if r.returncode not in (0, 1) else ''))
print('gotos: %d' % sum(len(re.findall(r'\bgoto\b', funcs[n])) for n in funcs if n.startswith('t_')))
