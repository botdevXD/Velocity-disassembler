import glob, os, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
here, work = os.path.dirname(os.path.abspath(__file__)), os.path.abspath(sys.argv[1])
os.makedirs(work, exist_ok=True)
llvm = r'C:\Program Files\LLVM\bin'
def stub(name, install, symbols):
    targets = '[ x86_64-macos, i386-macos, arm64-macos ]'
    open(os.path.join(work, name), 'w', newline='\n').write(
        f"--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '{install}'\nexports:\n  - targets: {targets}\n    symbols: [ {', '.join(symbols)} ]\n...\n")
stub('libSystem.tbd', '/usr/lib/libSystem.B.dylib', ['_printf', '_malloc', '_free', '_strcmp', '_strlen', '_memcpy', '_memmove', '_memcmp', '_memset', '_abort', '_environ_count', '___stack_chk_fail', '___stack_chk_guard', '__Unwind_Resume', 'dyld_stub_binder', '___bzero', '___udivdi3', '___umoddi3', '___divdi3', '___moddi3', '_bzero', '_memset_pattern16'])
stub('libc++.tbd', '/usr/lib/libc++.1.dylib', ['___cxa_throw', '___cxa_allocate_exception', '___cxa_begin_catch', '___cxa_end_catch', '___cxa_pure_virtual', '___gxx_personality_v0', '__ZTIi', '__ZTIPKc', '__ZTVN10__cxxabiv117__class_type_infoE', '__ZTVN10__cxxabiv120__si_class_type_infoE', '__Znwm', '__ZdlPv', '__ZdlPvm', '__Znwj', '__ZdlPvj', '__ZSt9terminatev', '___cxa_rethrow'])
def run(cmd):
    r = subprocess.run(cmd, cwd=work, capture_output=True, text=True, errors='replace')
    return '' if not r.returncode else ' '.join(cmd) + '\n' + (r.stdout + r.stderr)[-1500:]
def build(v):
    name, arch, opt, version, main, src = v
    cc = [llvm + r'\clang.exe', '-target', f'{arch}-apple-macos{version}', '-c', f'-{opt}', '-nostdinc', '-w', '-fno-ident', *(['-fexceptions', '-fcxx-exceptions', '-std=c++17'] if src.endswith('pp') else ['-DMAC', '-I', os.path.join(here, '..', 'elf', 'linux32'), '-isystem', glob.glob(llvm + r'\..\lib\clang\*\include')[0]]),
          '-fstack-protector-strong', *(['-DMAIN'] if main else []), src, '-o', name + '.o']
    ld = [llvm + r'\ld64.lld.exe', '-arch', arch, '-platform_version', 'macos', version, version, *([] if main else ['-dylib', '-install_name', '@rpath/' + name]), '-o', name, name + '.o', 'libSystem.tbd', 'libc++.tbd']
    return name, run(cc) or run(ld)
subject, c = os.path.join(here, 'subject.cpp'), os.path.join(here, '..', 'roundtrip', 'subject.c')
jobs = [(f'{kind}_{arch}_{opt}_{version}', arch, opt, version, kind == 'main', subject)
        for kind in ('main', 'lib') for arch, versions in (('x86_64', ('10.12', '10.15', '13.0')), ('arm64', ('13.0',))) for opt in ('O0', 'O2') for version in versions]
jobs += [(f'c_x86_64_{opt}_{version}', 'x86_64', opt, version, False, c) for opt in ('O0', 'O2') for version in ('10.15', '13.0')]
bad = 0
with ThreadPoolExecutor(8) as ex:
    for name, err in ex.map(build, jobs):
        if err: bad += 1; print(name, 'FAILED\n' + err)
def fat(name, parts):
    at, head, body = 0x4000, b'', b''
    for cpu, sub, file in parts:
        data = open(os.path.join(work, file), 'rb').read()
        head += struct.pack('>IIIII', cpu, sub, at + len(body), len(data), 14)
        body += data + b'\0' * (-len(data) % 0x4000)
    open(os.path.join(work, name), 'wb').write((struct.pack('>II', 0xCAFEBABE, len(parts)) + head).ljust(at, b'\0') + body)
if not bad:
    fat('universal', [(0x0100000C, 0, 'main_arm64_O2_13.0'), (0x01000007, 3, 'main_x86_64_O2_13.0')])
    fat('universal_arm', [(0x0100000C, 0, 'main_arm64_O2_13.0')])
print(f'{len(jobs)} built, {bad} failed')
sys.exit(bad != 0)
