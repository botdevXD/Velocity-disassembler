import hashlib, json, os, subprocess, sys
velocity_dism, work, files = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), [os.path.abspath(f) for f in sys.argv[3:]]
os.makedirs(work, exist_ok=True)
windows = os.name == 'nt'
env = None
if windows:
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
pushes = ['rbx', 'rsi+8', 'rdi+rcx*8+16', 'r12', 'r13+400', 'r14+rax', 'r15+8']
body = lambda ptr: ''.join(f'    push {ptr} [{p}]\n' for p in pushes) + f'    add rsp, {8 * len(pushes)}\n    ret\n'
if windows:
    open(os.path.join(work, 'pushes.asm'), 'w').write('.code\nt_pushes PROC\n' + body('qword ptr') + 't_pushes ENDP\nEND\n')
    run('ml64 /nologo /c /Fo pushes.obj pushes.asm')
    run('link /nologo /DLL /NOENTRY /OUT:pushes.dll /EXPORT:t_pushes pushes.obj')
    files.append(os.path.join(work, 'pushes.dll'))
else:
    open(os.path.join(work, 'pushes.s'), 'w').write('.intel_syntax noprefix\n.text\n.globl t_pushes\n.type t_pushes,@function\nt_pushes:\n' + body('qword ptr') + '.size t_pushes,.-t_pushes\n.section .note.GNU-stack,"",@progbits\n')
    run('gcc -shared -nostdlib -o pushes.so pushes.s')
    open(os.path.join(work, 'whole.c'), 'w').write('#include <stdio.h>\nint main(int c, char** v) { printf("%d %s %g\\n", c, v[0], c * 1.5); return 0; }\n')
    run('gcc -O2 -static -o whole whole.c')
    files += [os.path.join(work, 'pushes.so'), os.path.join(work, 'whole')]
def once(f, n, *more):
    out = [os.path.join(work, f'{n}.{e}') for e in ('c', 'asm')]
    r = subprocess.run([velocity_dism, f, '--export-c', out[0], '--export-asm', out[1], *more], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=100)
    if r.returncode: return f'exit {r.returncode}'
    seen = [hashlib.md5(open(o, 'rb').read()).hexdigest() for o in out]
    for o in out: os.remove(o)
    return ' '.join(seen)
bad = 0
for f in files:
    first = once(f, 'one', '--threads', '1')
    odd = [x for x in [first] + [once(f, 'many') for _ in range(6)] if x != first or x.startswith('exit')]
    if odd: print(f'  {os.path.basename(f)}: {len(odd)} of 7 runs are different or failed ({odd[0]})')
    bad += bool(odd)
print(f'steady check: {len(files)} files, {bad} problems')
sys.exit(bool(bad))
