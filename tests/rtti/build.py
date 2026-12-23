import json, os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
here, work = os.path.dirname(os.path.abspath(__file__)), os.path.abspath(sys.argv[1])
os.makedirs(work, exist_ok=True)
def environment(arch):
    cache = os.path.join(work, arch + '.json')
    if os.path.exists(cache): return json.load(open(cache))
    vswhere = os.path.join(os.environ['ProgramFiles(x86)'], 'Microsoft Visual Studio', 'Installer', 'vswhere.exe')
    vs = subprocess.check_output([vswhere, '-latest', '-prerelease', '-products', '*', '-property', 'installationPath'], text=True).strip()
    out = subprocess.check_output(f'"{vs}\\VC\\Auxiliary\\Build\\vcvarsall.bat" {"x64" if arch == "x64" else "x64_x86"} >nul 2>nul && set', shell=True, text=True, errors='replace')
    env = dict(l.split('=', 1) for l in out.splitlines() if '=' in l)
    json.dump(env, open(cache, 'w'))
    return env
def build(v):
    cc, arch, opt = v
    name, env, src = f'{cc}_{arch}_{opt}', environment(arch), os.path.join(here, 'subject.cpp')
    d = os.path.join(work, name); os.makedirs(d, exist_ok=True)
    flags = f'/nologo /std:c++20 /EHsc /GR /{opt} /Z7 /MT /LD'
    if cc == 'msvc': cmd = f'cl {flags} "{src}" /Fe:{name}.dll /link /DEBUG:FULL /OPT:REF,ICF /INCREMENTAL:NO /PDB:{name}.pdb'
    else: cmd = f'"C:\\Program Files\\LLVM\\bin\\clang-cl.exe" --target={"x86_64" if arch == "x64" else "i686"}-pc-windows-msvc -fuse-ld=lld {flags} "{src}" /Fe:{name}.dll /link /DEBUG /OPT:REF /PDB:{name}.pdb'
    r = subprocess.run(cmd, cwd=d, env=env, shell=True, capture_output=True, text=True, errors='replace')
    return name, r.returncode, (r.stdout + r.stderr)[-1500:]
for a in ('x64', 'x86'): environment(a)
with ThreadPoolExecutor(4) as ex:
    for name, rc, out in ex.map(build, [(c, a, o) for c in ('msvc', 'clang') for a in ('x64', 'x86') for o in ('Od', 'O2')]): print(name, 'ok' if not rc else 'FAILED\n' + out)
