import json, os, re, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
velocity_dism, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
os.makedirs(work, exist_ok=True)
cache = os.path.join(work, 'env.json')
if os.path.exists(cache): env = json.load(open(cache))
else:
    vswhere = os.path.join(os.environ['ProgramFiles(x86)'], 'Microsoft Visual Studio', 'Installer', 'vswhere.exe')
    vs = subprocess.check_output([vswhere, '-latest', '-prerelease', '-products', '*', '-property', 'installationPath'], text=True).strip()
    envs = subprocess.check_output(f'"{vs}\\VC\\Auxiliary\\Build\\vcvarsall.bat" x64_x86 >nul 2>nul && set', shell=True, text=True, errors='replace')
    env = dict(l.split('=', 1) for l in envs.splitlines() if '=' in l)
    json.dump(env, open(cache, 'w'))
def run(cmd):
    r = subprocess.run(cmd, cwd=work, env=env, shell=True, capture_output=True, text=True, errors='replace', timeout=60)
    if r.returncode: sys.exit(r.stdout + r.stderr)
    return r.stdout
src = os.path.join(here, 'doubles.c')
wanted = re.findall(r'(?m)^EXPORT double (t_\w+)\(', open(src).read())
check = '''#include <windows.h>
#include <stdio.h>
int main(void) {
  HMODULE dll = LoadLibraryA("OPT.dll");
  if (!dll) return 2;
  double values[] = {0.0, 1.0, -1.0, 2.5, -1e300, 1234567.891};
  for (int i = 0; i < 6; ++i) for (int j = 0; j < 6; ++j) {
'''
f = '(double (*)(double, double))'
for name in wanted: check += f'    if (({f}GetProcAddress(dll, "{name}"))(values[i], values[j]) != ({f}D_{name})(values[i], values[j])) puts("{name}");\n'
check += '  }\n  return 0;\n}\n'
bad = total = 0
for opt in ('Od', 'O1', 'O2'):
    run(f'cl /nologo /{opt} /GS- /LD /Fo{opt}.obj /Fe{opt}.dll "{src}"')
    out = subprocess.run([velocity_dism, f'{opt}.dll', '--decompile-exports'], cwd=work, capture_output=True, text=True, errors='replace', timeout=60).stdout
    code = {n: m.group(0) for n in wanted if (m := re.search(r'(?ms)^[^\n]*\b%s\([^\n]*\)\n\{.*?^\}' % n, out))}
    shown = dict(code)
    wrong = {n for n in wanted if n not in code or 'float' in code[n]}
    code = {n: re.sub(r'\b(t_\w+)\(', r'D_\1(', c) for n, c in code.items()}
    with open(os.path.join(work, f'{opt}.c'), 'w') as f_:
        f_.write('#include <math.h>\n' + ''.join(c.split('\n')[0] + ';\n' for c in code.values()) + '\n'.join(code.values()) + '\n')
        f_.write('\n'.join(l for l in check.replace('OPT', opt).split('\n') if not any(f'"{n}"' in l for n in wrong)))
    run(f'cl /nologo /w /Od /Fo{opt}_check.obj /Fe{opt}_check.exe {opt}.c')
    wrong |= set(run(f'.\\{opt}_check.exe').split())
    for n in sorted(wrong): print(f'  /{opt} {n} is wrong: {shown.get(n, "missing")}')
    total += len(wanted)
    bad += len(wrong)
print(f'doubles check: {total} functions, {bad} problems')
sys.exit(bool(bad))
