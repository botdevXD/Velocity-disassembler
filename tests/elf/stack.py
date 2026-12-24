import os, re, subprocess, sys
velocity_dism, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
os.makedirs(work, exist_ok=True)
sources = {
'start.s': '''.intel_syntax noprefix
.text
.globl _start
.type _start,@function
_start:
  xor ebp, ebp
  mov r9, rdx
  pop rsi
  mov rdx, rsp
  and rsp, -16
  push rax
  push rsp
  lea r8, last[rip]
  lea rcx, first[rip]
  lea rdi, main[rip]
  call qword ptr __libc_start_main@GOTPCREL[rip]
  hlt
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
''',
'moves.s': '''.intel_syntax noprefix
.text
.globl moves
.type moves,@function
moves:
  sub rsp, 24
  mov qword ptr [rsp], rdi
  mov qword ptr [rsp+8], rsi
  mov qword ptr [rsp+16], rdx
  push rcx
  pop qword ptr [rsp+8]
  push qword ptr [rsp+16]
  pop qword ptr [rsp]
  mov rax, qword ptr [rsp]
  shl rax, 4
  add rax, qword ptr [rsp+8]
  imul rax, qword ptr [rsp+16]
  add rsp, 24
  ret
.size moves,.-moves
.section .note.GNU-stack,"",@progbits
''',
'subject.c': '''long long moves(long long, long long, long long, long long);
void first(int c, char** v, char** e) {}
void last(void) {}
int main(int c, char** v) { return (int)moves(c, 2, 3, 4); }
''',
'plain.c': 'int main(int c, char** v) { return c; }\n',
'check.c': '''#include <stdio.h>
long long moves(long long, long long, long long, long long), ours(long long, long long, long long, long long);
int main(void) {
    int wrong = 0;
    for (long long k = 1; k < 2000; ++k) wrong += moves(k, k * 7, k ^ 91, k * k) != ours(k, k * 7, k ^ 91, k * k);
    printf("%d of 1999 results differ\\n", wrong);
    return wrong != 0;
}
'''}
def write(name, text):
    with open(os.path.join(work, name), 'w') as f: f.write(text)
def run(*cmd): return subprocess.run(cmd, cwd=work, capture_output=True, text=True, errors='replace', timeout=100)
def build(*cmd):
    r = run('gcc', '-w', *cmd)
    if r.returncode: sys.exit(r.stderr[:3000])
def decompile(file, name):
    at = re.search(r'(?m)^\s*\d+: ([0-9a-f]+) .* %s$' % name, run('readelf', '-sW', file).stdout)
    out = run(velocity_dism, file, '--decompile', '0x' + at.group(1)).stdout
    return out[out.index('// args'):] if '// args' in out else out
bad = 0
def check(what, ok, text):
    global bad
    bad += not ok
    print(('ok    ' if ok else 'WRONG ') + what + ('' if ok else '\n' + text))
for name, text in sources.items(): write(name, text)
build('-O1', '-nostartfiles', 'subject.c', 'start.s', 'moves.s', '-o', 'subject')
build('-O1', 'plain.c', '-o', 'plain')
for file, given in ('subject', 'first, last'), ('plain', '0, 0'):
    text = decompile(file, '_start')
    m = re.search(r'__libc_start_main\(main, \w+, &\w+, %s, a3, &(\w+)\);' % given, text)
    check(f'{file}: _start', bool(m and re.search(r'(?m)^  %s = \w+;$' % m.group(1), text)), text)
text = decompile('subject', 'moves')
write('ours.c', '#define __int64 long long\n#define __fastcall\n' + re.sub(r'\bmoves\(', 'ours(', text))
build('-O1', 'check.c', 'ours.c', 'moves.s', '-o', 'check')
r = run('./check')
check('subject: moves, ' + r.stdout.strip(), r.returncode == 0, text)
print(f'{bad} wrong')
sys.exit(bad != 0)
