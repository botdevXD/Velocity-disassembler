#define EXPORT __declspec(dllexport) __declspec(noinline)

EXPORT int t_dense(int a, int b) { switch (a) { case 0: return 10; case 1: return 25; case 2: return b; case 3: return 99; case 4: return 3; } return -1; }
EXPORT int t_shifted(int a, int b) { switch (a) { case 10: return 10; case 11: return b; case 12: return 7; case 13: return 99; case 14: return 3; } return -1; }
EXPORT int t_gaps(int a, int b) { switch (a) { case 1: return 10; case 2: return 25; case 3: return b; case 40: return 99; case 41: return 3; case 42: return 12; case 70: return 5; } return -1; }
EXPORT int t_chars(int a, int b) { switch ((unsigned char)a) { case 'a': return 1; case 'b': return b; case 'x': return 2; case 'q': return 3; case '0': return 4; case '%': return 9; } return 0; }
EXPORT int t_breaks(int a, int b) { int r = 0; switch (a) { case 1: r = 5; break; case 2: r = 6; break; case 3: r = b; break; case 50: r = 8; break; case 51: r = 2; break; case 90: r = 1; } return r + b; }
EXPORT int t_messages(int a, int b) { switch (a) { case 0x02: return 1; case 0x05: return b; case 0x0F: return 3; case 0x10: return 4; case 0x100: return b + 1; case 0x111: return 6; case 0x113: return 7; case 0x118: return 8; } return 0; }
EXPORT int t_falls(int a, int b) { switch (a) { case 0: return b; case 1: b += 3; case 2: b *= 2; break; case 3: return -b; case 7: b ^= 9; break; case 9: case 10: case 11: return 4; case 200: b--; break; case -5: return 1; default: return 0; } return b + a; }
EXPORT int t_loops(int a, int b) { int s = a; for (int i = 0; i < 70; ++i) switch ((a + i) & 63) { case 0: s++; break; case 3: s += 2; break; case 9: s ^= 5; break; case 30: s -= b; break; case 31: s *= 3; break; case 60: s += i; break; default: s += 1; } return s; }

#define WIDE ((long long)a + ((long long)(b & 8) << 29))
EXPORT int t_wide(int a, int b) { switch (WIDE) { case 0: return 10; case 1: return 25; case 2: return b; case 3: return 99; case 4: return 3; } return -1; }
EXPORT int t_wide_one(int a, int b) { long long v = WIDE; switch (v) { case 1: return a * 3; case 2: return b + 25; case 3: return a ^ 77; case 4: return 99 - b; case 5: return 3; case 6: return b * b; } return -1; }
EXPORT int t_wide_far(int a, int b) { unsigned long long v = WIDE; switch (v) { case 100: return a * 3; case 101: return b + 25; case 102: return a ^ 77; case 103: return 99 - b; case 104: return 3; case 105: return b * b; } return -1; }
EXPORT int t_wide_below(int a, int b) { long long v = WIDE; switch (v) { case -2: return a * 3; case -1: return b + 25; case 0: return a ^ 77; case 1: return 99 - b; case 2: return 3; case 3: return b * b; } return -1; }
EXPORT int t_wide_gaps(int a, int b) { long long v = WIDE; switch (v) { case 1: case 3: case 5: case 7: case 9: return a + 1; case 2: case 4: case 20: return b * 5; case 11: case 13: case 15: return a ^ b; case 17: case 18: return 7; case 19: case 21: case 22: return 99; } return 0; }
EXPORT int t_wide_loops(int a, int b) { int s = a; for (long long i = WIDE; i < WIDE + 9; ++i) switch (i) { case 1: s++; break; case 2: s += 2; break; case 3: s ^= 5; break; case 4: s -= b; break; case 5: s *= 3; break; case 6: s += (int)i; break; } return s; }
