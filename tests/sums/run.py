import json, os, re, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
velocity_dism, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
os.makedirs(work, exist_ok=True)
cache = os.path.join(work, 'env.json')
if os.path.exists(cache): env = json.load(open(cache))
else:
    vswhere = os.path.join(os.environ['ProgramFiles(x86)'], 'Microsoft Visual Studio', 'Installer', 'vswhere.exe')
    vs = subprocess.check_output([vswhere, '-latest', '-prerelease', '-products', '*', '-property', 'installationPath'], text=True).strip()
    envs = subprocess.check_output(f'"{vs}\\VC\\Auxiliary\\Build\\vcvarsall.bat" x64 >nul 2>nul && set', shell=True, text=True, errors='replace')
    env = dict(l.split('=', 1) for l in envs.splitlines() if '=' in l)
    json.dump(env, open(cache, 'w'))
def run(cmd):
    r = subprocess.run(cmd, cwd=work, env=env, shell=True, capture_output=True, text=True, errors='replace', timeout=60)
    if r.returncode: sys.exit(r.stdout + r.stderr)
    return r.stdout
src = os.path.join(here, 'sums.c')
wanted = re.findall(r'(?m)^EXPORT (\w+) (t_\w+)\((.*)\) \{', open(src).read())
check = '''#include <windows.h>
#include <stdio.h>
typedef unsigned int u32;
typedef long long i64;
static const int ints[] = {0, 1, -1, 7, 0x7FFFFFFF, (int)0x80000000, 0x40000000, -100000};
static const i64 longs[] = {0, 1, -1, 5, 0x7FFFFFFF, 0x80000000LL, 0x123456789ALL, -0x123456789ALL};
static const double reals[] = {0.0, 1.0, 0.1, 0.3, 1e16, -1e16, 1e300, 1e-300};
int main(void) {
  HMODULE dll = LoadLibraryA("OPT.dll");
  if (!dll) return 2;
  for (int i = 0; i < 8; ++i) for (int j = 0; j < 8; ++j) for (int k = 0; k < 8; ++k) {
'''
pick = {'int': 'ints', 'u32': 'ints', 'i64': 'longs', 'double': 'reals'}
for ret, name, args in wanted:
    types = [a.split()[0] for a in args.split(', ')]
    values = ', '.join(f'({t}){pick[t]}[{n}]' for t, n in zip(types, 'ijk'))
    f = f'{ret} (*)({", ".join(types)})'
    check += f'    {{ {ret} x = (({f})GetProcAddress(dll, "{name}"))({values}), y = (({f})D_{name})({values}); if (memcmp(&x, &y, sizeof x)) puts("{name}"); }}\n'
check += '  }\n  return 0;\n}\n'
bad = total = 0
for opt in ('Od', 'O1', 'O2'):
    run(f'cl /nologo /{opt} /GS- /LD /Fo{opt}.obj /Fe{opt}.dll "{src}"')
    out = subprocess.run([velocity_dism, f'{opt}.dll', '--decompile-exports'], cwd=work, capture_output=True, text=True, errors='replace', timeout=60).stdout
    code = {n: m.group(0) for _, n, _ in wanted if (m := re.search(r'(?ms)^[^\n]*\b%s\([^\n]*\)\n\{.*?^\}' % n, out))}
    for _, n, _ in wanted:
        if n not in code: sys.exit(f'/{opt} {n} is missing')
    with open(os.path.join(work, f'{opt}.c'), 'w') as f:
        f.write('double COERCE_DOUBLE(unsigned __int64 x) { return *(double*)&x; }\n' + '\n'.join(re.sub(r'\b(t_\w+)\(', r'D_\1(', c) for c in code.values()) + '\n' + check.replace('OPT', opt))
    run(f'cl /nologo /w /Od /Fo{opt}_check.obj /Fe{opt}_check.exe {opt}.c')
    wrong = set(run(f'.\\{opt}_check.exe').split())
    for n in sorted(wrong): print(f'  /{opt} gives another result: {code[n]}')
    total += len(wanted)
    bad += len(wrong)
print(f'sums check: {total} functions, {bad} problems')
sys.exit(bool(bad))
