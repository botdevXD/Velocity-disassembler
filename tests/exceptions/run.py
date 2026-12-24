import json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
sys.dont_write_bytecode = True
from common import flat, invent

here = os.path.dirname(os.path.abspath(__file__))
tool, arch, work, options = os.path.abspath(sys.argv[1]), sys.argv[2], os.path.abspath(sys.argv[3]), sys.argv[4:]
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
seed = next((int(o[7:]) for o in options if o.startswith('random=')), 0)
given = next((os.path.abspath(o[7:]) for o in options if o.startswith('source=')), '')
compile_only = 'compile' in options
options = [o for o in options if not o.startswith(('random=', 'source=')) and o != 'compile']
subject = given or os.path.join(here, 'subject.cpp')

if seed:
    text = invent(subject, seed, 24, True)
    subject = os.path.join(work, 'subject.cpp')
    open(subject, 'w', encoding='utf-8', newline='\n').write(text)
clang = 'clang' in options
compiler = f'"C:\\Program Files\\LLVM\\bin\\clang-cl.exe" {"-m64" if arch == "x64" else "-m32"} -Wno-everything' if clang else 'cl'
flags = ' '.join(o for o in options if o != 'clang') or '/O2'
r = run(f'{compiler} /nologo {flags} /LD /MD /GS- /EHs "{subject}" /Fe:subject.dll', shell=True)
if r.returncode: sys.exit(r.stdout + r.stderr)
if clang and seed:
    r = run(f'cl /nologo /Od /LD /MD /GS- /EHs "{subject}" /Fe:plain.dll /Fo:plain.obj', shell=True)
    if r.returncode: sys.exit(r.stdout + r.stderr)
names = re.findall(r'(?m)^T (t_\w+)\(', open(subject, encoding='utf-8').read())
r = run([tool, 'subject.dll', '--decompile-exports'])
open(os.path.join(work, 'raw.txt'), 'w').write(r.stdout + r.stderr)
if '// args' not in r.stdout: sys.exit('no pseudocode: ' + (r.stdout + r.stderr)[-400:])
base = int(re.search(r'image base\s*: 0x([0-9A-F]+)', r.stdout).group(1), 16)
funcs = {}
for f in re.split(r'(?m)^// args[^\n]*\n', r.stdout[r.stdout.index('// args'):])[1:]:
    m = re.search(r'\b(\w+)\(', f)
    if m: funcs[m.group(1)] = f

KINDS = {'int': '.H', 'Error': '.?AUError@@', 'struct Error': '.?AUError@@', 'std::exception': '.?AVexception@std@@', 'class std::exception': '.?AVexception@std@@'}
def kind(text):
    into = ''
    m = re.search(r'\bv\d+$', text)
    if m: into = m.group(0); text = text[:m.start()].rstrip()
    ref = '&' in text; plain = re.sub(r'\bconst\b|&', '', text).strip()
    if plain == '...': return 'NULL', '', False
    if re.sub(r'\s', '', plain) == 'char*': return '".PEAD"' if arch == 'x64' else '".PAD"', into, False
    return '"' + KINDS.get(plain, plain) + '"', into, ref

def early(rows):
    out, i = [], 0
    while i < len(rows):
        m = re.match(r'^(\s*)__try$', rows[i])
        end = next(k for k in range(i + 1, len(rows)) if rows[k] == m[1] + '}') if m else 0
        if not m or not rows[end + 1].startswith(m[1] + '__finally // '): out.append(rows[i]); i += 1; continue
        last = next(k for k in range(end + 2, len(rows)) if rows[k] == m[1] + '}')
        body = [x.replace('AbnormalTermination()', '1') for x in rows[end + 2:last + 1]]
        out.append(rows[i])
        for x in early(rows[i + 1:end + 1]): out += body if x.strip() == '_local_unwind();' else [x]
        out += [rows[end + 1]] + early(rows[end + 2:last + 1])
        i = last + 1
    return out

def convert(rows, slots=None):
    out, i = [], 0
    if slots is None:
        slots = {}
        for r in rows:
            if m := re.match(r'^  .*?\b(v\d+); // \[\w+([+-][0-9A-F]+)h\]', r): slots[int(m[2], 16)] = m[1]
    second = lambda v: next((slots[at + 4] for at, name in slots.items() if name == v and at + 4 in slots), None)
    while i < len(rows):
        if m := re.match(r'^(\s*)(__wind|__unwind|__finally // .*)$', rows[i]):
            if m[2] == '__wind': out.append(m[1] + '__try'); i += 1; continue
            end = next(k for k in range(i + 1, len(rows)) if rows[k] == m[1] + '}')
            out.append(f"{m[1]}__except ( anything(GetExceptionInformation(), {int(m[2] == '__unwind')}) )")
            inner = [x.replace('AbnormalTermination()', '1') for x in convert(rows[i + 1:end], slots)]
            out += [inner[0], m[1] + '  __int64 kept_[32]; keep(kept_);'] + inner[1:] + [m[1] + '  again(kept_);', m[1] + '}']; i = end + 1; continue
        m = re.match(r'^(\s*)catch \( (.*) \)$', rows[i])
        if not m: out.append(re.sub(r'^(\s*)try$', r'\1__try', rows[i])); i += 1; continue
        pad, clauses = m[1], []
        while i < len(rows) and (m := re.match(r'^(\s*)catch \( (.*) \)$', rows[i])) and m[1] == pad:
            end = next(k for k in range(i + 1, len(rows)) if rows[k] == pad + '}')
            clauses.append((kind(m[2]), convert(rows[i + 1:end + 1], slots))); i = end + 1
        types = ', '.join(c[0][0] for c in clauses); into = ', '.join(f'(void*)&{c[0][1]}' if c[0][1] else '0' for c in clauses)
        sizes = ', '.join('-1' if c[0][2] else f'(int)sizeof({c[0][1]})' if c[0][1] else '0' for c in clauses)
        out.append(f'{pad}__except ( seen(GetExceptionInformation(), {len(clauses)}, (const char*[]){{{types}}}, (void*[]){{{into}}}, (int[]){{{sizes}}}) )')
        out.append(pad + '{'); out.append(pad + '  int which_ = g_which; __int64 kept_[32]; keep(kept_);')
        for k, (what, body) in enumerate(clauses):
            out.append(f'{pad}  if ( which_ == {k + 1} )')
            if 'Error' in what[0] and not what[2] and (more := second(what[1])): body = [body[0], f'{pad}    {more} = part(1);'] + body[1:]
            out += body
        out.append(pad + '}')
    return out

shared = os.path.join(os.path.dirname(here), 'roundtrip', 'defs.h').replace('\\', '/')
head = f'#include <windows.h>\n#include "{shared}"\nextern _BYTE* g_delta; extern int g_which; int seen(void*, int, const char**, void**, const int*); void keep(void*); void again(const void*); extern char kept_[]; int anything(void*, int); int part(int);\nextern void *p_note, *p_throw, *p_touch, *p_open, *p_close; extern int *p_log, *p_total;\n'
head += '#define x_note(v) ((int(*)(int))p_note)((int)(v))\n#define x_throw(v) ((int(*)(int))p_throw)((int)(v))\n#define x_touch(v) ((int(*)(int*))p_touch)((int*)(v))\n#define x_open(p, v) ((int(*)(int*, int))p_open)((int*)(p), (int)(v))\n#define x_close(p) ((int(*)(int*))p_close)((int*)(p))\n#define g_log p_log\n#define g_count (*p_total)\n'
good = []
for n in names:
    if n not in funcs: continue
    rows = funcs[n].splitlines()
    body = '\n'.join(flat(convert(early(rows))))
    body = body.replace('NtCurrentTeb()->NtTib.ExceptionList', '0')
    body = re.sub(r'\b(\w*_?CxxThrowException|sub_[0-9A-F]+)\(0(LL)?, 0(LL)?\);', 'again(kept_);', body)
    body = re.sub(r'\bthrow;', 'again(kept_);', body)
    body = re.sub(r'\b\w+!', '', body)
    text = head
    for k, va in set(re.findall(r'\b(byte|word|dword|qword|unk|off)_([0-9A-F]+)\b', body)): text += f'#define {k}_{va} (*({dict(byte="_BYTE", unk="_BYTE", word="_WORD", dword="_DWORD", qword="__int64", off="__int64")[k]}*)(g_delta + 0x{va}))\n'
    for m in set(re.findall(r'\bsub_([0-9A-F]+)\b(?!\()', body)): text += f'#define sub_{m} ((__int64)(g_delta + 0x{m}))\n'
    for m in set(re.findall(r'\bsub_([0-9A-F]+)\(', body)): text += f'#define sub_{m}(...) ((__int64(*)())(g_delta + 0x{m}))(__VA_ARGS__)\n'
    filters = re.findall(r'__except \( ((?:sub|loc)_[0-9A-F]+)\(', body)
    for k, m in enumerate(dict.fromkeys(filters)): text += f'#define {m}(x) (((EXCEPTION_POINTERS*)(x))->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && {"(int)a1 > 2" if n == "t_two" and not k else "1"})\n'
    open(os.path.join(work, f'd_{n}.c'), 'w').write(text + body.replace(n + '(', 'D_' + n + '(', 1))
r = run('cl /nologo /MP6 /c /Od /GS- /TC ' + ' '.join(f'd_{n}.c' for n in names if n in funcs), shell=True)
broken = {}
for m in re.finditer(r'd_(\w+)\.c\((\d+)\): (?:fatal )?error ([^\n]*)', r.stdout): broken.setdefault(m[1], f'line {m[2]}: {m[3]}')
for n, why in broken.items(): print(f'  {n}: {why}')
good = [n for n in names if n in funcs and n not in broken]
if compile_only: print(f'{arch} {" ".join(sys.argv[4:])}: {len(good)} of {len(names)} compile'); sys.exit(len(good) != len(names))
with open(os.path.join(work, 'names.inc'), 'w') as f:
    f.write('extern "C" {\n' + ''.join(f'void D_{n}(void);\n' for n in good) + '}\nstruct Entry { const char* name; void* f; };\nstatic const Entry kEntries[] = {' + ', '.join(f'{{"{n}", {"(void*)&D_" + n if n in good else "nullptr"}}}' for n in names) + f'}};\nstatic const unsigned long long kBase = 0x{base:X}ull;\n')
r = run(f'cl /nologo /O2 /EHa- /MT /std:c++17 /I. "{os.path.join(here, "check.cpp")}" ' + ' '.join(f'd_{n}.obj' for n in good) + ' /Fe:check.exe', shell=True)
if r.returncode: sys.exit(r.stdout + r.stderr)
def one(n):
    try: r = subprocess.run([os.path.join(work, 'check.exe'), n], cwd=work, capture_output=True, text=True, errors='replace', timeout=int(os.environ.get("LIMIT", "8")))
    except subprocess.TimeoutExpired: return n, f'  {n:10} HANGS\n'
    return n, r.stdout + ('' if r.returncode in (0, 1) else f'  {n:10} CRASHES {r.returncode & 0xFFFFFFFF:X}\n')
with ThreadPoolExecutor(4) as pool: results = list(pool.map(one, names))
wrong = [text for _, text in results if text]
print(f'{arch} {" ".join(options)}: {len(names)} functions, {len(wrong)} wrong\n' + ''.join(wrong), end='')
sys.exit(bool(wrong))
