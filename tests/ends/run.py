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
asm = open(os.path.join(here, 'ends.asm')).read()
exported = re.findall(r'(?m)^(t_\w+) PROC', asm)
run(f'ml /nologo /c /Cx /Fo ends.obj "{os.path.join(here, "ends.asm")}"')
run('link /nologo /DLL /NOENTRY /SAFESEH:NO /DYNAMICBASE:NO /MAP:ends.map /OUT:ends.dll ends.obj ' + ' '.join(f'/EXPORT:{n}' for n in exported))
where = {n: int(a, 16) for n, a in re.findall(r'(?m)^ [0-9a-f]{4}:[0-9a-f]{8} +(\w+) +([0-9a-f]{8}) ', open(os.path.join(work, 'ends.map')).read())}
out = subprocess.run([velocity_dism, 'ends.dll', '--funcs', '1000', '--decompile-exports'], cwd=work, capture_output=True, text=True, errors='replace', timeout=60).stdout
found = {int(a, 16): int(n) for a, n in re.findall(r'(?m)^ +0x([0-9A-F]{16}) \S+ +\d+ +(\d+)', out)}
bad = []
for n in re.findall(r'(?m)^(\w+) PROC', asm):
    if where[n] not in found: bad.append(f'{n} is missing')
for n in ('inside_it', 'filter_it', 'handle_it'):
    if where[n] in found: bad.append(f'{n} is not a function')
size = lambda n: len(re.findall(r'(?m)^    (?!db|dd)[a-z]', re.search(r'(?ms)^%s PROC$(.*?)^%s ENDP' % (n, n), asm).group(1).replace('    fill', '')))
for n in ('t_guarded', 't_tail', 'next_plain', 't_copy', 'stop_it'):
    if where[n] in found and found[where[n]] != size(n): bad.append(f'{n} has {found[where[n]]} instructions instead of {size(n)}')
body = lambda n: (re.search(r'(?ms)^[^\n]*\b%s\([^\n]*\)\n\{.*?^\}' % n, out) or [''])[0]
for n, want in {'t_tail': [r'return sub_%X\(' % where['tail_plain'], r'return sub_%X\(' % where['tail_framed']], 't_thunk': [r'sub_%X\(' % where['behind_it']], 't_stops': [r'if \( !a1 \)\n +return sub_%X\(\);\n +sub_%X\(\);' % (where['after_it'], where['stop_it'])]}.items():
    for w in want:
        if not re.search(w, body(n)): bad.append(f'{n} lacks {w}\n{body(n)}')

vs64 = os.path.join(env['VCINSTALLDIR'], 'Auxiliary', 'Build', 'vcvarsall.bat')
envs = subprocess.check_output(f'"{vs64}" x64 >nul 2>nul && set', shell=True, text=True, errors='replace')
env = dict(l.split('=', 1) for l in envs.splitlines() if '=' in l)
run(f'ml64 /nologo /c /Cx /Fo ends64.obj "{os.path.join(here, "ends64.asm")}"')
wanted = {'t_padded': 7, 'after_padded': 4, 't_exact': 6, 'after_exact': 4, 't_widest': 9, 'after_widest': 4, 't_goes': 6}
run('link /nologo /DLL /NOENTRY /DYNAMICBASE:NO /MAP:ends64.map /OUT:ends64.dll ends64.obj ' + ' '.join(f'/EXPORT:{n}' for n in wanted))
where = {n: int(a, 16) for n, a in re.findall(r'(?m)^ [0-9a-f]{4}:[0-9a-f]{8} +(\w+) +([0-9a-f]{16}) ', open(os.path.join(work, 'ends64.map')).read())}
out = subprocess.run([velocity_dism, 'ends64.dll', '--funcs', '1000'], cwd=work, capture_output=True, text=True, errors='replace', timeout=60).stdout
found64 = {int(a, 16): int(n) for a, n in re.findall(r'(?m)^ +0x([0-9A-F]{16}) \S+ +\d+ +(\d+)', out)}
for n, size in wanted.items():
    if found64.get(where[n]) != size: bad.append(f'{n} has {found64.get(where[n])} instructions instead of {size}')
for b in bad: print('  ' + b)
print(f'ends check: {len(found) + len(found64)} functions, {len(bad)} problems')
sys.exit(bool(bad))
