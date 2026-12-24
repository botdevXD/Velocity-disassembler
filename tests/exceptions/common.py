import random, re

def invent(subject, seed, functions, windows, depth=4):
    r = random.Random(seed)
    head = open(subject, encoding='utf-8').read().split('T t_flag')[0]
    objects, made = 'struct Note' in head, [0]
    def value(): return r.choice(['a', 'r', 'a - 1', 'r + a', 'a + 1', '(r & 7)', str(r.randrange(6)), str(r.randrange(100))])
    def thrower(): return f'x_throw({r.choice(["a", "a - 1", "a - 2", "a + 1", "r & 3", str(r.randrange(5))])})'
    def body(depth, loop, tries):
        out = []
        for _ in range(r.randrange(1, 4)):
            k = r.randrange(14)
            if objects and depth and r.random() < .3:
                made[0] += 1; n = f'n{made[0]}'
                out.append(f'{{ Note {n}({value()}); {body(depth - 1, loop, tries)} r += {n}.id; }}')
            elif k < 3: out.append(f'r {r.choice(["=", "+=", "-=", "^="])} {value()};')
            elif k < 5: out.append(f'x_note({value()});')
            elif k < 7: out.append(f'r += {thrower()};' if r.random() < .5 else f'{thrower()};')
            elif k < 9 and depth: out.append(f'if ({value()} {r.choice(["<", ">", "==", "!="])} {value()}) {{ {body(depth - 1, loop, tries)} }}' + (f' else {{ {body(depth - 1, loop, tries)} }}' if r.random() < .5 else ''))
            elif k == 9 and depth and loop < 2:
                v = 'ij'[loop]; out.append(f'for (int {v} = 0; {v} < {r.randrange(2, 5)}; ++{v}) {{ {body(depth - 1, loop + 1, tries)} }}')
            elif k == 10 and loop and r.random() < .5: out.append(f'if (r > {r.randrange(60)}) {r.choice(["break", "continue"])};')
            elif k == 11 and r.random() < .3: out.append(f'if (r == {value()}) return r + {r.randrange(9)};')
            elif depth and tries < 3:
                kinds = r.sample([('int v', 'r += v;'), r.choice([('const Error& e', 'r += e.code;'), ('Error e', 'r ^= e.code + e.extra;')]), ('const char* s', 'r += s[0];'), ('const std::exception&', 'r += 5;')], r.randrange(0, 3))
                kinds = sorted(kinds, key=lambda x: x[0]) + ([('...', '')] if r.random() < .7 or not kinds else [])
                out.append(f'try {{ {body(depth - 1, loop, tries + 1)} }}' + ''.join(f' catch ({t}) {{ {use} {body(depth - 1, loop, tries + 1)} {"throw;" if r.random() < .08 else ""} }}' for t, use in kinds))
            else: out.append(f'x_note({value()});')
        return ' '.join(out)
    def last(depth, loop, safe):
        out = []
        for _ in range(r.randrange(1, 4)):
            k = r.randrange(12)
            if k < 2: out.append(f'r {r.choice(["=", "+=", "-=", "^="])} {value()};')
            elif k < 4: out.append(f'x_note({value()});')
            elif k < 6 and not safe: out.append(f'r += {r.choice(["x_touch(p)", thrower()])};')
            elif k < 8 and depth: out.append(f'if ({value()} {r.choice(["<", ">", "==", "!="])} {value()}) {{ {last(depth - 1, loop, safe)} }}')
            elif k == 8 and depth and loop < 2:
                v = 'ij'[loop]; out.append(f'for (int {v} = 0; {v} < {r.randrange(2, 5)}; ++{v}) {{ {last(depth - 1, loop + 1, safe)} }}')
            elif depth and not safe and r.random() < .7: out.append(f'__try {{ {last(depth - 1, loop, safe)} }} __finally {{ {"if (AbnormalTermination()) x_note(77); " if r.random() < .4 else ""}{last(1, 2, True)} }}')
            elif depth and not safe: out.append(f'__try {{ {last(depth - 1, loop, safe)} }} __except (EXCEPTION_EXECUTE_HANDLER) {{ r += 50; {last(1, 2, True)} }}')
            else: out.append(f'x_note({value()});')
        return ' '.join(out)
    if objects and windows: head += ''.join(f'T t_s{i}(int a, int* p) {{ int r = {r.randrange(9)}; __try {{ {last(4, 0, False)} }} __finally {{ {last(1, 2, True)} x_note(r); }} return r; }}\n' for i in range(functions // 2))
    return head + ''.join(f'T t_r{i}(int a, int* p) {{ int r = {r.randrange(9)}; {body(depth, 0, 0) if depth > 3 else ""} try {{ {body(depth - 1, 0, 1)} }} catch (...) {{ x_note(r); r += 100; }} x_note(r); return r; }}\n' for i in range(functions))

def flat(rows):
    size, out = 0, []
    places = [re.match(r'^  (.*?)(\**)(v\d+)(\[(\d+)\])?; // \[[er]sp\+([0-9A-F]+)h\]', r) for r in rows]
    used = [m[6] for m in places if m]
    for r, m in zip(rows, places):
        if not m or (used.count(m[6]) > 1 and 'BYREF' not in r): out.append(r); continue
        at, kind = int(m[6], 16), (m[1] + m[2]).strip()
        size = max(size, at + 4096)
        out.append(f'#define {m[3]} (*({kind} ({"*)" + m[4] if m[4] else "*)"})(frame_ + 0x{at:X}))')
    if size: out.insert(next(i for i, r in enumerate(out) if r == '{') + 1, f'  __declspec(align(16)) char frame_[{size}];')
    return out
