import concurrent.futures as cf, http.client, json, os, re, shutil, socket, struct, subprocess, sys, tempfile, time

exes, files = os.path.abspath(sys.argv[1]), [os.path.abspath(f) for f in sys.argv[2:]]
end = '.exe' if os.name == 'nt' else ''
bad = 0
def need(ok, what):
    global bad
    if not ok: bad += 1; print('  FAILED:', what)
    return ok

class Client:
    def __init__(self, port):
        self.c = http.client.HTTPConnection('127.0.0.1', port, timeout=60); self.n = 0; self.h = {}
        r = self.rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1'}})
        self.info = r['result']; self.h = {'Mcp-Session-Id': self.session, 'MCP-Protocol-Version': '2025-06-18'}
        self.post({'jsonrpc': '2.0', 'method': 'notifications/initialized'}, 202)
    def post(self, body, status=200):
        self.c.request('POST', '/mcp', json.dumps(body), {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream', **self.h})
        r = self.c.getresponse(); d = r.read(); self.session = r.headers.get('Mcp-Session-Id', '')
        need(r.status == status, f'status {r.status} for {str(body)[:80]}')
        return json.loads(d) if d else None
    def rpc(self, method, params=None):
        self.n += 1
        r = self.post({'jsonrpc': '2.0', 'id': self.n, 'method': method, 'params': params or {}})
        need(r.get('id') == self.n and r.get('jsonrpc') == '2.0', f'answer to {method}')
        return r
    def tool(self, name, error=False, **a):
        r = self.rpc('tools/call', {'name': name, 'arguments': a})
        if 'result' not in r: need(False, f'{name}: {r}'); return None
        r = r['result']
        need(r['isError'] == error, f'{name} {str(a)[:80]}: {r["content"][0]["text"][:200]}')
        if r['isError']: return r['content'][0]['text']
        v = json.loads(r['content'][0]['text'])
        need(v == r['structuredContent'], name + ': two different answers')
        return v['result'] if list(v) == ['result'] else v

def listening(port):
    s = socket.socket(); s.settimeout(1)
    try: s.connect(('127.0.0.1', port)); return True
    except OSError: return False
    finally: s.close()

def free(first, n):
    while any(listening(p) for p in range(first, first + n)): first += 1
    return first

class App:
    def __init__(self, file, port):
        self.dir = tempfile.mkdtemp(prefix='velocity_mcp_')
        self.file = os.path.join(self.dir, os.path.basename(file)); shutil.copy(file, self.file)
        open(os.path.join(self.dir, 'imgui.ini'), 'w').write(f'[Velocity][MCP]\nPort={port}\nAutostart=1\n')
        self.p = subprocess.Popen([os.path.join(exes, 'velocity_dism' + end), self.file], cwd=self.dir)
    def client(self, port):
        end, said = time.time() + 20, 'nobody is there'
        while time.time() < end:
            try:
                c = Client(port)
                said = c.tool('server_health')['status']
                if said == 'ok': return c
            except OSError: pass
            time.sleep(.05)
        need(False, f'port {port}: {said}'); self.close(); sys.exit(1)
    def close(self):
        self.p.kill(); self.p.wait(); shutil.rmtree(self.dir, ignore_errors=True)

def raw(port, data, more=b''):
    s = socket.create_connection(('127.0.0.1', port), 10); s.sendall(data)
    if more: time.sleep(.05); s.sendall(more)
    out = b''
    s.settimeout(5)
    try:
        while (b := s.recv(65536)): out += b
    except OSError: pass
    s.close()
    return out.decode('latin1')

def protocol(port, c):
    need(c.info['protocolVersion'] == '2025-06-18' and c.info['serverInfo']['name'] == 'velocity-dism' and 'tools' in c.info['capabilities'], 'initialize')
    need(c.rpc('initialize', {'protocolVersion': '1999-01-01'})['result']['protocolVersion'] == '2025-11-25', 'unknown version')
    need(c.rpc('ping')['result'] == {}, 'ping')
    need(c.rpc('nothing/here')['error']['code'] == -32601, 'unknown method')
    need(c.rpc('tools/call', {'name': 'nope'})['error']['code'] == -32602, 'unknown tool')
    need(c.post([{'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}, {'jsonrpc': '2.0', 'method': 'x'}, {'jsonrpc': '2.0', 'id': 'b', 'method': 'ping'}]) ==
         [{'jsonrpc': '2.0', 'id': i, 'result': {}} for i in (1, 'b')], 'several at once')
    need(c.post({'jsonrpc': '2.0', 'id': 9})['error']['code'] == -32600, 'no method')
    head = lambda method='POST', path='/mcp', host=f'127.0.0.1:{port}', extra='', n=0: f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra}Content-Length: {n}\r\n\r\n'.encode()
    ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
    for name, data, want in [
        ('GET', head('GET'), '405'), ('another path', head(path='/x'), '404'), ('not JSON', head(n=3) + b'{,}', '400'),
        ('a web page', head(extra='Origin: https://evil.example\r\n', n=len(ping)) + ping, '403'), ('another name', head(host='evil.example', n=len(ping)) + ping, '403'),
        ('a name that starts the same', head(host='localhost.evil.example', n=len(ping)) + ping, '403'), ('no host', b'POST /mcp HTTP/1.1\r\n\r\n', '403'),
        ('a page of this computer', head(extra='Origin: http://localhost:6274\r\n', n=len(ping)) + ping, '200'), ('localhost', head(host='localhost', n=len(ping)) + ping, '200'),
        ('not HTTP', b'hello there\r\n\r\n', '400'), ('a long head', b'POST /mcp HTTP/1.1\r\nX: ' + b'a' * 70000, '431'), ('a huge body', head(n=1 << 40), '413'), ('a wrong length', head(n='x'), '400')]:
        r = raw(port, data)
        need(r.startswith('HTTP/1.1 ' + want), f'{name}: {r[:60]!r}')
    chunks = f'POST /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n'.encode() + ping[:5] + b'\r\n'
    need('"result":{}' in raw(port, chunks, f'{len(ping) - 5:x}\r\n'.encode() + ping[5:] + b'\r\n0\r\n\r\n'), 'chunks')
    need('100 Continue' in raw(port, head(extra='Expect: 100-continue\r\n', n=len(ping)), ping), 'Expect')
    need(raw(port, head(n=100) + b'{')[:9] in ('', 'HTTP/1.1 '), 'half a body')
    tools = c.rpc('tools/list')['result']['tools']
    for t in tools:
        s = t['inputSchema']
        need(t['description'] and s['type'] == 'object' and set(s['required']) <= set(s['properties']), 'schema of ' + t['name'])
    return [t['name'] for t in tools]

num = lambda a: int(a, 16)

def answers(c, app, dirname):
    cli = lambda *a: subprocess.run([os.path.join(exes, 'velocity_dism_cli' + end), app.file, *a], capture_output=True, cwd=dirname)
    s = c.tool('survey_binary')
    need(c.tool('survey_binary', detail_level='minimal')['statistics'] == s['statistics'], 'minimal survey')
    base = num(s['metadata']['base_address'])
    fns = c.tool('list_funcs', queries={'count': 0})[0]
    need(len(fns['data']) == fns['total'] == s['statistics']['total_functions'] and fns['next_offset'] is None, 'all functions')
    paged, at = [], 0
    while at is not None:
        p = c.tool('list_funcs', queries=[{'offset': at, 'count': 7}])[0]; paged += p['data']; at = p['next_offset']
        if len(paged) > 200: paged += fns['data'][len(paged):]; break
    need(paged == fns['data'], 'pages of functions')
    half = fns['data'][len(fns['data']) // 2:]
    one = next((f for f in half if num(f['size']) > 32 and not f['addr'][2:].isdigit()), half[0])
    for q in (one['addr'], one['name'], hex(num(one['addr']) - base), str(num(one['addr'])), one['addr'][2:] if base else one['addr']):
        need(c.tool('lookup_funcs', queries=[q])[0]['fn'] == one, f'lookup {q}')
    need([x['fn'] is None for x in c.tool('lookup_funcs', queries=one['name'].split(',')[0] + ', nothing_at_all')][-1:] == [True], 'lookup of nothing')
    need([f['name'] for f in fns['data'] if f['name'].lower().startswith('sub_')] == [f['name'] for f in c.tool('list_funcs', queries={'filter': 'sub_*', 'count': 0})[0]['data']], 'filter')
    need([f['name'] for f in fns['data'] if re.search('^s.*[0-9]$', f['name'], re.I)] == [f['name'] for f in c.tool('list_funcs', queries={'filter': '/^s.*[0-9]$/', 'count': 0})[0]['data']], 'expression')

    out = os.path.join(dirname, 'all.c')
    cli('--export-c', out)
    text = open(out, encoding='latin1').read() if os.path.exists(out) else ''
    want = {num(m[1]): m[2].strip() for m in re.finditer(r'^// (0x[0-9a-f]+)\n(.*?)(?=^// 0x[0-9a-f]+\n|\Z)', text, re.M | re.S)}
    need(want, 'the command line wrote nothing')
    some = fns['data'] if len(fns['data']) < 400 else fns['data'][::len(fns['data']) // 400]
    data = open(app.file, 'rb').read()
    for f in some:
        d = c.tool('decompile', addr=f['addr'])
        if num(f['addr']) in want: need(d['code'].strip() == want[num(f['addr'])], f'pseudocode of {f["name"]}')
        for r in d['refs']: need(r['name'] in d['code'] and not r['name'].startswith('LABEL_'), f'{r} in {f["name"]}')
        a = c.tool('disasm', addr=f['addr'], include_total=True, max_instructions=5)
        lines, cur = a['asm']['lines'], a['cursor']
        while 'next' in cur:
            p = c.tool('disasm', addr=f['addr'], offset=cur['next']); lines += p['asm']['lines']; cur = p['cursor']
        need(len(lines) == a['total_instructions'] and len({l['addr'] for l in lines}) == len(lines), f'instructions of {f["name"]}')
        blocks = c.tool('basic_blocks', addrs=f['addr'])[0]['blocks']
        starts = {b['start'] for b in blocks}
        need(all(x in starts for b in blocks for x in b['successors'] + b['predecessors']) and {b['start'] for b in blocks} <= {l['addr'] for l in lines}, f'blocks of {f["name"]}')
        for l in lines:
            for r in l.get('refs', []):
                if len(lines) < 60 and num(r['addr']) != num(l['addr']):
                    x = c.tool('xrefs_to', addrs=r['addr'], limit=1000)[0]
                    if x['more']: continue
                    need(l['addr'] in [y['addr'] for y in x['xrefs']] or not x['xrefs'], f'{l} is no reference to {r}')
        for x in c.tool('callees', addrs=[f['addr']])[0]['callees']:
            if x['type'] == 'internal':
                r = c.tool('xrefs_to', addrs=x['addr'], limit=1000)[0]
                need(r['more'] or {l['addr'] for l in lines} & {y['addr'] for y in r['xrefs']}, f'{f["name"]} calls {x["name"]}')
    a = c.tool('analyze_function', addr=one['name'], include_asm=True)
    need(a['decompiled'] == c.tool('decompile', addr=one['addr'])['code'] and a['prototype'] in a['decompiled'] and a['assembly'], 'analyze_function')
    g = c.tool('callgraph', roots=s['entrypoints'][0]['addr'], max_depth=50)[0]
    ids = {n['addr'] for n in g['nodes']}
    need(len(ids) == len(g['nodes']) and all(e['from'] in ids and e['to'] in ids for e in g['edges']), 'callgraph')
    need(c.tool('callgraph', roots=s['entrypoints'][0]['addr'], max_nodes=3)[0]['truncated'] == (len(ids) > 3), 'callgraph limit')

    b = bytes(num(x) for x in c.tool('get_bytes', regions={'addr': one['addr'], 'size': 24})[0]['data'].split())
    need(b in data, 'bytes')
    for ty, f in {'u8': '<B', 'i8': '<b', 'u16': '<H', 'i16be': '>h', 'u32le': '<I', 'i32': '<i', 'u64': '<Q', 'i64be': '>q'}.items():
        need(c.tool('get_int', queries=[{'addr': one['addr'], 'ty': ty}])[0]['value'] == struct.unpack_from(f, b)[0], ty)
    need('error' in c.tool('get_int', queries={'addr': one['addr'], 'ty': 'x7'})[0], 'a type that is none')
    strs, at = [], 0
    while at is not None:
        r = c.tool('find_regex', pattern='.', limit=500, offset=at); strs += r['matches']; at = r['cursor'].get('next')
        if len(strs) > 3000: break
    need(len(strs) == s['statistics']['total_strings'] or len(strs) > 3000, f'{len(strs)} strings')
    for x in strs[:: max(1, len(strs) // 60)]:
        if len(x['string']) < 1000: need(c.tool('get_string', addrs=x['addr'])[0]['value'] == x['string'], f'string {x}')
    x = max(strs[:500], key=lambda x: len(x['string']))
    need(x['addr'] in c.tool('find', type='string', targets=[x['string'][:40].upper()])[0]['matches'], 'find a string')
    pat = ' '.join('%02X' % v for v in b[:4]) + ' ?? ? ' + ' '.join('%02x' % v for v in b[6:9])
    r = c.tool('find_bytes', patterns=pat)[0]
    need(one['addr'] in r['matches'] and r['n'] == len(r['matches']) == len(re.findall(b'(?s)(?=' + re.escape(b[:4]) + b'..' + re.escape(b[6:9]) + b')', data)), f'find_bytes {pat}: {r["n"]}')
    need(c.tool('find_bytes', patterns=['zz'])[0]['error'], 'bytes that are none')
    for fmt in ('ida', 'x64dbg'):
        for f in some[:: max(1, len(some) // 25)]:
            r = c.tool('make_signature', addrs=f['addr'], format=fmt)[0]
            if r['signature']: need(c.tool('find_bytes', patterns=r['signature'])[0]['matches'] == [f['addr']], f'signature {r}')
            else: need('somewhere else' in r['error'] or 'no code' in r['error'], f'signature {r}')
    d = [x for x in c.tool('disasm', addr=one['addr'])['asm']['lines'] if num(one['addr']) <= num(x['addr']) < num(one['addr']) + num(one['size'])]
    l = d[len(d) // 2]
    word = l['instruction'].split()[0]
    hits, start = [], one['addr']
    while start:
        r = c.tool('search_text', pattern=word, start=start, end=hex(num(one['addr']) + num(one['size'])), limit=2)
        hits += [h['addr'] for h in r['hits'] if h['addr'] not in hits]; start = r['cursor'].get('next')
    need(l['addr'] in hits and set(hits) >= {x['addr'] for x in d if x['instruction'].split()[0] == word}, f'search_text {word}: {hits}')
    need(c.tool('search_text', pattern='(', regex=True, error=True), 'a broken expression')
    i = c.tool('imports', count=0)
    need(len(i['data']) == i['total'] == s['statistics']['total_imports'], 'imports')
    e = c.tool('exports', count=0)
    need(e['total'] == s['statistics']['total_exports'], 'exports')
    gl = c.tool('list_globals', queries={'count': 5})[0]
    for x in gl['data']: need(c.tool('get_global_value', queries=x['name'])[0].get('value'), f'value of {x}')
    v = c.tool('int_convert', inputs=[{'text': '0x41424344'}, {'text': '-1', 'size': 4}, {'text': '255'}, {'text': 'zz'}])
    need([x['result'] and (x['result']['decimal'], x['result']['hexadecimal'], x['result']['bytes'], x['result']['ascii']) for x in v] ==
         [('1094861636', '0x41424344', '44 43 42 41', 'DCBA'), ('-1', '0xffffffff', 'ff ff ff ff', None), ('255', '0xff', 'ff', None), None], f'int_convert {v}')
    for name, a in [('decompile', {}), ('decompile', {'addr': 'no such thing'}), ('decompile', {'addr': '0xffffffffffff0000'}), ('find', {'type': 'x', 'targets': '1'}), ('rename', {'batch': {}}),
                    ('get_string', {}), ('disasm', {'addr': one['addr'], 'offset': -1})]:
        need(c.tool(name, error=True, **a), f'{name} {a}')
    return one, some

def comments(c, one):
    lines = c.tool('disasm', addr=one['addr'])['asm']['lines']
    before = c.tool('decompile', addr=one['addr'])
    l = lines[len(lines) // 2]
    r = c.tool('set_comments', items=[{'addr': l['addr'], 'comment': 'from "MCP" // ; here'}, {'addr': one['addr'], 'comment': 'the\nstart'}, {'addr': 'no such thing', 'comment': 'x'}])
    need([x.get('ok', False) for x in r] == [True, True, False] and r[2]['error'], f'set_comments {r}')
    now = c.tool('disasm', addr=one['addr'])['asm']['lines']
    need([x.get('comment') for x in now if 'comment' in x] == ['the start', 'from "MCP" // ; here'], 'comments in disasm')
    code = c.tool('decompile', addr=one['addr'])
    need('// the start' in code['code'] and '// from "MCP" // ; here' in code['code'] and code['refs'] == before['refs'], 'comments in decompile')
    c.tool('set_comments', items=[{'addr': l['addr'], 'comment': ''}, {'addr': one['addr'], 'comment': ''}])
    need(c.tool('decompile', addr=one['addr']) == before and c.tool('disasm', addr=one['addr'])['asm']['lines'] == lines, 'the comments are gone')
    need(c.tool('set_comments', items=[], error=True), 'no comments')

def changes(c, app, one, some, port):
    comments(c, one)
    free_ = os.path.join(app.dir, 'mine.veldb')
    dry = c.tool('rename', batch={'func': {'addr': one['addr'], 'name': 'My_Function'}, 'dry_run': True})
    need(dry['summary']['ok'] == 1 and c.tool('lookup_funcs', queries=one['addr'])[0]['fn'] == one, 'dry run')
    r = c.tool('rename', batch={'func': [{'addr': one['name'], 'name': 'My_Function'}, {'addr': one['addr'], 'name': 'not a name'}, {'addr': 'nothing_here', 'name': 'x'}]})
    need(['error' in x for x in r['func']] == [False, True, True] and r['summary'] == {'total': 3, 'ok': 1, 'failed': 2}, f'rename {r}')
    need(c.tool('decompile', addr='My_Function')['code'].find('My_Function(') > 0, 'the new name in the pseudocode')
    need(c.tool('server_health')['unsaved_changes'], 'unsaved')
    c.tool('jump_to', addr='My_Function')
    need(c.tool('get_cursor')['fn']['name'] == 'My_Function', 'the window went there')
    c.tool('jump_to', addr='0x1', error=False) if False else None
    need('.veldb' in c.tool('idb_save', path=os.path.join(app.dir, 'x.exe'), error=True), 'another extension')
    open(os.path.join(app.dir, 'other.veldb'), 'w').write('precious')
    need('already' in c.tool('idb_save', path=os.path.join(app.dir, 'other.veldb'), error=True) and open(os.path.join(app.dir, 'other.veldb')).read() == 'precious', 'another file is safe')
    need(c.tool('idb_save', path=free_)['path'] == free_ and os.path.getsize(free_) > 1000 and not c.tool('server_health')['unsaved_changes'], 'saved')
    need(c.tool('idb_save')['path'] == free_, 'saved again')
    c.tool('rename', batch={'func': [{'addr': one['addr'], 'name': ''}]})
    done = 0
    for f in some:
        code = c.tool('decompile', addr=f['addr'])['code']
        names = [n for n in dict.fromkeys(re.findall(r'\b(?:v\d+|a\d+)\b', code))][:6]
        if len(names) < 2: continue
        new = [f'local_{n}' for n in names]
        want = re.sub(r'\b(?:' + '|'.join(names) + r')\b', lambda m: 'local_' + m.group(), code)
        pairs = [{'func_addr': f['addr'], 'old': a, 'new': b} for a, b in zip(names, new)]
        need(c.tool('rename', batch={'local': pairs, 'dry_run': True})['summary']['ok'] == len(names) and c.tool('decompile', addr=f['addr'])['code'] == code, f'dry run of variables in {f}')
        r = c.tool('rename', batch={'local': pairs + [{'func_addr': f['addr'], 'old': 'nothing_here', 'new': 'x'}, {'func_addr': f['addr'], 'old': new[0], 'new': new[1]}, {'func_addr': f['addr'], 'old': new[0], 'new': 'while'}]})
        need(['error' in x for x in r['local']] == [False] * len(names) + [True] * 3, f'variables of {f}: {r}')
        need(c.tool('decompile', addr=f['addr'])['code'] == want, f'variables in the pseudocode of {f}')
        c.tool('rename', batch={'local': [{'func_addr': f['addr'], 'old': b, 'new': ''} for b in new]})
        need(c.tool('decompile', addr=f['addr'])['code'] == code, f'the old variables of {f}')
        done += 1
    need(done, 'functions with variables')
    print('variables renamed in', done, 'functions')
    need(c.tool('lookup_funcs', queries=one['addr'])[0]['fn'] == one, 'the old name again')

def together(port, c, some):
    want = {f['addr']: c.tool('decompile', addr=f['addr'])['code'] for f in some[:40]}
    def work(k):
        me = Client(port)
        for i in range(25):
            f = some[(k * 7 + i) % min(40, len(some))]['addr']
            if k == 0: me.tool('rename', batch={'data': []} if False else {'func': [{'addr': some[-1]['addr'], 'name': f'Name{i}' if i < 24 else ''}]})
            elif k < 6: need(re.sub(r'Name\d+', some[-1]['name'], me.tool('decompile', addr=f)['code']) == want[f], 'the same answer for everybody')
            elif k == 6: me.tool('search_text', pattern='mov', limit=500)
            else: me.tool('find_bytes', patterns='48 8B ??', limit=50)
        return 1
    with cf.ThreadPoolExecutor(8) as ex: need(sum(ex.map(work, range(8))) == 8, 'all clients')

def main():
    t = time.time()
    port = free(20000 + os.getpid() % 2000 * 8, 5)
    taken = [socket.socket(), socket.socket(), socket.socket(socket.AF_INET6)]
    taken[2].setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    for i, s in enumerate(taken): s.bind((['127.0.0.1', '0.0.0.0', '::'][i], port + i)); s.listen()
    app = App(files[0], port); c = app.client(port + 3)
    names = protocol(port + 3, c)
    second = App(files[-1], port); d = second.client(port + 4)
    need(second.file == d.tool('server_health')['input_path'], 'the second window has its own server')
    print(f'{len(names)} tools, ports and protocol: {bad} problems, {time.time() - t:.0f} s')
    for who, cl, p in [(app, c, port + 3), (second, d, port + 4)]:
        one, some = answers(cl, who, who.dir)
        changes(cl, who, one, some, p); together(p, cl, some)
        print(f'{os.path.basename(who.file)}: {len(some)} functions, {bad} problems, {time.time() - t:.0f} s')
    for s in taken: s.close()
    app.close()
    again = App(files[0], port + 3); again.client(port + 3)
    again.close(); second.close()
    print(f'mcp check: {bad} problems, {time.time() - t:.0f} s')
    sys.exit(bad != 0)
main()
