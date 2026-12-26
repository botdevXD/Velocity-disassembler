import json, os, re, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
velocity_dism, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
os.makedirs(work, exist_ok=True)
def environment(arch):
    cache = os.path.join(work, f'env_{arch}.json')
    if os.path.exists(cache): return json.load(open(cache))
    vswhere = os.path.join(os.environ['ProgramFiles(x86)'], 'Microsoft Visual Studio', 'Installer', 'vswhere.exe')
    vs = subprocess.check_output([vswhere, '-latest', '-prerelease', '-products', '*', '-property', 'installationPath'], text=True).strip()
    envs = subprocess.check_output(f'"{vs}\\VC\\Auxiliary\\Build\\vcvarsall.bat" {"x64" if arch == "x64" else "x64_x86"} >nul 2>nul && set', shell=True, text=True, errors='replace')
    env = dict(l.split('=', 1) for l in envs.splitlines() if '=' in l)
    json.dump(env, open(cache, 'w'))
    return env
def run(cmd):
    r = subprocess.run(cmd, cwd=work, env=env, shell=True, capture_output=True, text=True, errors='replace', timeout=60)
    if r.returncode: sys.exit(r.stdout + r.stderr)
    return r.stdout
src = os.path.join(here, 'switches.c')
wanted = re.findall(r'(?m)^EXPORT int (t_\w+)\(', open(src).read())
check = '''#include <windows.h>
#include <stdio.h>
int main(void) {
  HMODULE dll = LoadLibraryA("OPT.dll");
  if (!dll) return 2;
  for (int a = -10; a < 300; ++a) for (int b = 1; b < 9; b += 7) {
'''
f = '(int (*)(int, int))'
for name in wanted: check += f'    if (({f}GetProcAddress(dll, "{name}"))(a, b) != ({f}D_{name})(a, b)) puts("{name}");\n'
check += '  }\n  return 0;\n}\n'
bad = total = 0
for arch, level in [(a, o) for a in ('x86', 'x64') for o in ('Od', 'O1', 'O2')]:
    env, opt = environment(arch), f'{arch}_{level}'
    run(f'cl /nologo /{level} /GS- /LD /Fo{opt}.obj /Fe{opt}.dll "{src}"')
    out = subprocess.run([velocity_dism, f'{opt}.dll', '--decompile-exports'], cwd=work, capture_output=True, text=True, errors='replace', timeout=60).stdout
    code = {n: m.group(0) for n in wanted if (m := re.search(r'(?ms)^[^\n]*\b%s\([^\n]*\)\n\{.*?^\}' % n, out))}
    shown = dict(code)
    wrong = {n for n in wanted if n not in code or '*)(' in code[n]}
    code = {n: re.sub(r'\b(t_\w+)\(', r'D_\1(', c) for n, c in code.items() if n not in wrong}
    with open(os.path.join(work, f'{opt}.c'), 'w') as f_:
        f_.write(f'#include "{here}/../roundtrip/defs.h"\n'.replace('\\', '/') + ''.join(c.split('\n')[0] + ';\n' for c in code.values()) + '\n'.join(code.values()) + '\n')
        f_.write('\n'.join(l for l in check.replace('OPT', opt).split('\n') if not any(f'"{n}"' in l for n in wrong)))
    run(f'cl /nologo /w /Od /Fo{opt}_check.obj /Fe{opt}_check.exe {opt}.c')
    wrong |= set(run(f'.\\{opt}_check.exe').split())
    for n in sorted(wrong): print(f'  {arch} /{level} {n} is wrong: {shown.get(n, "missing")}')
    total += len(wanted)
    bad += len(wrong)
print(f'switches check: {total} functions, {bad} problems')
sys.exit(bool(bad))
