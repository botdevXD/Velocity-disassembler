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
names = re.findall(r'(?m)^(t_\w+) PROC', open(os.path.join(here, 'calls.asm')).read())
run(f'ml /nologo /c /Cx /Fo calls.obj "{os.path.join(here, "calls.asm")}"')
run('link /nologo /DLL /NOENTRY /SAFESEH:NO /OUT:calls.dll calls.obj ' + ' '.join(f'/EXPORT:{n}' for n in names))
text = subprocess.run([velocity_dism, 'calls.dll', '--decompile-exports'], cwd=work, capture_output=True, text=True, errors='replace', timeout=60).stdout
wanted = {
    't_wide': [r'sub_\w+\(&?v\d+, "a text that is passed on", 24\)', r'sub_\w+\(0, 0, 0, 0, 0\)'],
    't_choice': [r'sub_\w+\("%s and %s and %d", [^,]+, [^,]+, a2\)'],
    't_built': [r'sub_\w+\(&v\d+, a1\)', r'sub_\w+\([^,()]+, [^,()]+\)'],
    't_pair': [r'sub_\w+\(\*?\w+, [^,]+\)'],
    't_kept': [r'sub_\w+\(&?v\d+, "a text that is passed on", 7\)'],
    't_minus': [r'__cdecl t_minus\(int a1, int a2\)'],
    't_passes': [r'__cdecl t_passes\(int a1\)', r't_minus\(a1, 3\)'],
}
bad = 0
for n in names:
    body = re.search(r'(?ms)^[^\n]*\b%s\([^\n]*\)\n\{.*?^\}' % n, text)
    body = body.group(0) if body else ''
    lost = [w for w in wanted[n] if not re.search(w, body)]
    bad += len(lost)
    if lost or '-v' in sys.argv: print(f'  {n}: ' + (f'MISSING {lost}' if lost else 'ok') + '\n' + body)
print(f'arguments check: {len(names)} functions, {bad} problems')
sys.exit(bad != 0)
