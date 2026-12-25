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
src, asm = os.path.join(here, 'nans.c'), os.path.join(here, 'unordered.asm')
wanted = re.findall(r'(?m)^EXPORT int (t_\w+)\(', open(src).read()) + re.findall(r'(?m)^(t_\w+) PROC', open(asm).read())
check = '''#include <windows.h>
#include <stdio.h>
static double same(double x) { return x; }
int main(void) {
  HMODULE dll = LoadLibraryA("OPT.dll");
  if (!dll) return 2;
  double zero = same(0.0), values[] = {0.0, 1.0, -1.0, 2.5, 1e300, zero / zero};
  for (int i = 0; i < 6; ++i) for (int j = 0; j < 6; ++j) {
'''
f = '(int (*)(double, double))'
for name in wanted: check += f'    if (({f}GetProcAddress(dll, "{name}"))(values[i], values[j]) != ({f}D_{name})(values[i], values[j])) puts("{name}");\n'
check += '  }\n  return 0;\n}\n'
run(f'ml64 /nologo /c /Fo unordered.obj "{asm}"')
bad = total = 0
for opt in ('Od', 'O1', 'O2'):
    run(f'cl /nologo /{opt} /GS- /LD /Fo{opt}.obj /Fe{opt}.dll "{src}" unordered.obj /link /EXPORT:t_unordered /EXPORT:t_ordered')
    out = subprocess.run([velocity_dism, f'{opt}.dll', '--decompile-exports'], cwd=work, capture_output=True, text=True, errors='replace', timeout=60).stdout
    code = {n: m.group(0) for n in wanted if (m := re.search(r'(?ms)^[^\n]*\b%s\([^\n]*\)\n\{.*?^\}' % n, out))}
    for n in wanted:
        if n not in code: sys.exit(f'/{opt} {n} is missing')
    used = sorted(set(re.findall(r'\b(sub_[0-9A-F]+)\(', ''.join(code.values()))))
    with open(os.path.join(work, f'{opt}.c'), 'w') as f:
        f.write('#include <math.h>\n' + ''.join(f'static short {n}(double x) {{ return fpclassify(x); }}\n' for n in used))
        f.write('\n'.join(re.sub(r'\b(t_\w+)\(', r'D_\1(', c) for c in code.values()) + '\n' + check.replace('OPT', opt))
    run(f'cl /nologo /w /Od /Fo{opt}_check.obj /Fe{opt}_check.exe {opt}.c')
    wrong = set(run(f'.\\{opt}_check.exe').split())
    for n in sorted(wrong): print(f'  /{opt} gives another result: {code[n]}')
    total += len(wanted)
    bad += len(wrong)
print(f'nans check: {total} functions, {bad} problems')
sys.exit(bool(bad))
