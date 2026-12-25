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
source = os.path.join(here, 'returns.c')
wanted = re.findall(r'(?m)^T (\w+\*?) +(\w+)\(', open(source).read())
bad = 0
for opt in ('/Od', '/O1', '/O2'):
    name = 'returns_' + opt[1:]
    r = subprocess.run(f'cl /nologo /LD /GS- {opt} "{source}" /Fo{name}.obj /Fe:{name}.dll', cwd=work, env=env, shell=True, capture_output=True, text=True, errors='replace', timeout=60)
    if r.returncode: sys.exit(r.stdout + r.stderr)
    text = subprocess.run([velocity_dism, name + '.dll', '--decompile-exports'], cwd=work, capture_output=True, text=True, errors='replace', timeout=60).stdout
    for kind, n in wanted:
        m = re.search(r'(?m)^(.*?) ?__fastcall %s\(' % n, text)
        shown = m.group(1) if m else 'nothing'
        if shown != kind if kind in ('float', 'double') else shown in ('float', 'double', 'void', 'nothing'):
            bad += 1
            print(f'  {opt} {n} returns {shown} instead of {kind}')
print(f'returns check: {len(wanted) * 3} functions, {bad} problems')
sys.exit(bad != 0)
