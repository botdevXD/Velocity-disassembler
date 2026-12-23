#include <windows.h>
#include <exception>
#pragma warning(disable : 4702 4716 4297)
#define T extern "C" __declspec(dllexport) __declspec(noinline) int

struct Error { int code; int extra; };
struct Failure : std::exception { int code; explicit Failure(int c) : code(c) {} };

extern "C" __declspec(dllexport) int g_log[4096] = {};
extern "C" __declspec(dllexport) int g_count = 0;

T x_note(int v) { if (g_count < 4096) g_log[g_count++] = v; return v; }
T x_throw(int kind) {
    x_note(1000 + kind);
    if (kind == 1) throw 7;
    if (kind == 2) throw Failure(21);
    if (kind == 3) throw "text";
    if (kind == 4) throw Error{33, 44};
    return kind;
}
T x_touch(int* p) { x_note(2000); return *p; }

T t_flag(int a, int* p) { bool ok = false; try { x_throw(a); ok = true; } catch (...) {} if (!ok) { x_note(1); return -1; } return 5; }
T t_state(int a, int* p) { int s = 1; try { s = 2; x_throw(a); s = 3; x_throw(a - 1); s = 4; } catch (...) { x_note(s); } return s * 10; }
T t_kinds(int a, int* p) { try { return x_throw(a); } catch (int v) { return x_note(v + 100); } catch (const Error& e) { return x_note(e.code + e.extra); } catch (const std::exception&) { return x_note(3); } catch (...) { return x_note(4); } }
T t_value(int a, int* p) { int r = 0; try { x_throw(a); r = 1; } catch (Error e) { r = e.code * 2 + e.extra; } catch (const char* s) { r = s[1]; } return r; }
T t_nested(int a, int* p) { int r = 0; try { try { x_throw(a); r = 1; } catch (int v) { r = v; x_throw(a + 3); r = 50; } r += 10; x_throw(a - 1); } catch (...) { x_note(r); r += 500; } return r; }
T t_again(int a, int* p) { int r = 0; try { try { x_throw(a); } catch (int) { r = 9; x_note(8); throw; } r = 2; } catch (int v) { r += v; } return r; }
T t_loop(int a, int* p) { int sum = 0; for (int i = 0; i < 6; ++i) { try { if (i == a) continue; x_throw(i); sum += i; } catch (int) { sum += 100; continue; } catch (...) { sum += 1000; if (i > 3) break; } sum += 7; } return sum; }
T t_retry(int a, int* p) { int left = 3; for (;;) { try { return x_throw(a) + left * 100; } catch (...) { if (--left == 0) return -7; a -= 1; } } }
T t_after(int a, int* p) { try { x_throw(a); return 1; } catch (...) { } x_note(77); return 2; }
T t_branch(int a, int* p) { int r = a; if (a & 1) { try { r = x_throw(a); } catch (...) { r = 60; } } else { try { r = x_throw(a) + 1; } catch (...) { r = 70; x_note(r); } } return r; }
T t_inner(int a, int* p) { int r = 1; try { x_throw(0); } catch (...) { r = 2; } try { x_throw(a); r += 10; } catch (...) { r += 20; } x_note(r); return r; }
T t_deep(int a, int* p) { int r = 0; try { r = 1; try { r = 2; try { r = 3; x_throw(a); r = 4; } catch (int) { x_note(r); r = 5; } r += 10; x_throw(a - 1); } catch (const Error&) { x_note(r); r = 6; } r += 100; x_throw(a - 2); } catch (...) { x_note(r); r += 1000; } return r; }
T t_switch(int a, int* p) { int r = 0; try { switch (a) { case 0: r = 5; break; case 1: r = 6; x_throw(1); break; case 2: r = 7; x_throw(2); r = 8; break; case 3: x_throw(4); break; default: r = 9; } x_note(r); } catch (int v) { r = r * 10 + v; } catch (...) { r = r * 10; } return r; }
T t_fault(int a, int* p) { int r = 1; __try { r = 2; *p = a; r = 3; } __except (EXCEPTION_EXECUTE_HANDLER) { r += 40; } return r; }
T t_read(int a, int* p) { int r = 0; __try { r = *p + a; } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { r = -9; x_note(r); } return r; }
T t_calls(int a, int* p) { int r = 1; __try { r = x_note(4); r += x_touch(p); r += 5; x_note(r); } __except (EXCEPTION_EXECUTE_HANDLER) { x_note(r); r = -r; } return r; }
T t_two(int a, int* p) { int r = 0; __try { __try { r = 1; x_touch(p); r = 2; } __except (a > 2 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { r += 10; } r += 100; } __except (EXCEPTION_EXECUTE_HANDLER) { r += 1000; } return r; }
T t_scan(int a, int* p) { int n = 0; __try { for (int i = 0; i < a; ++i) { n += p[i]; x_note(n); } } __except (EXCEPTION_EXECUTE_HANDLER) { n = -n - 1; } return n; }
T t_tail(int a, int* p) { int r = 0; try { x_throw(a); r = 3; } catch (...) { return -1; } x_note(5); x_throw(a + 1); return r; }
T t_seek(int a, int* p) { int r = 0; for (int i = 0; i < 8; ++i) { try { x_throw(i); r += i; } catch (int v) { r += v; if (i == a) return r; } catch (...) { if (r > a) break; r += 2; } x_note(r); } x_throw(a - 3); return r + 1; }
T t_inside(int a, int* p) { int r = 0; try { x_throw(a); r = 1; } catch (...) { r = 2; try { x_throw(a - 1); r = 3; } catch (int v) { x_note(r); r = v; } catch (const char* s) { r = s[0]; } x_note(r); r += 20; } x_note(r); return r; }
T t_empty(int a, int* p) { try { x_throw(a); } catch (...) {} x_note(1); try { x_throw(a - 1); } catch (...) {} x_note(2); try { x_throw(a - 2); } catch (...) {} return 3; }
T t_pair(int a, int* p) { int r = 0; if (a > 1) { x_note(9); try { x_throw(a); r = 1; } catch (int) { r = 2; } } else { try { x_throw(a); r = 4; } catch (int) { r = 5; } r += x_throw(0); } return r; }
T t_wait(int a, int* p) { int tries = 0; while (tries < 5) { ++tries; __try { x_touch(p); break; } __except (EXCEPTION_EXECUTE_HANDLER) { x_note(tries); if (tries == a) return -1; } } return tries; }
T t_guard(int a, int* p) { int r = x_note(a); __try { r += *p; } __except (EXCEPTION_EXECUTE_HANDLER) { return -5; } x_note(r); r += x_touch(p); return r; }
T t_around(int a, int* p) { int r = 7; try { try { x_throw(a - 2); } catch (const std::exception&) { r += 5; } } catch (...) {} x_note(r); return r; }
T t_skip(int a, int* p) { int r = 8; for (int i = 0; i < 3; ++i) { try { if (r < a + 1) { r = a + 1; x_throw(a + 1); } x_throw(r & 3); } catch (...) {} } return r; }
T t_last(int a, int* p) { int r = 0; for (int i = 0; i < 4; ++i) { r = 80 + i; try { x_throw(r & 3); } catch (const char* s) {} } x_note(r); return r; }
T t_lone(int a, int* p) { int r = 2; x_throw(a); x_throw(a); try { r -= r; } catch (const char* s) { r += s[0]; } for (int i = 0; i < 3; ++i) { x_note(r + a); x_throw(a - 1); } return r; }
T t_twice(int a, int* p) { int r = 8; try { x_note(a + 1); try { r += x_throw(a); } catch (int v) { r += v; } } catch (...) {} try { x_note(3); if (r == (r & 7)) return r + 8; } catch (...) {} x_note(r); return r; }
T t_leave(int a, int* p) { int r = 0; for (int i = 0; i < 5; ++i) { try { x_throw(i); r += 3; } catch (int v) { r += v; if (i < a) continue; break; } catch (const std::exception&) { x_note(i); break; } } x_note(r); return r + x_throw(0); }
T t_chain(int a, int* p) { int r = 8; try { try { r += x_throw(a); } catch (int v) { r += v; r += x_throw(r & 3); } } catch (...) {} x_note(r); return r; }
T t_apart(int a, int* p) { int r = 7; try { r += x_throw(3); } catch (const char* s) { r += s[0]; } try { if (r < 13) { r += x_throw(a - 2); } x_throw(a - 1); } catch (...) {} return r; }
T t_pass(int a, int* p) { int r = 7; try { try { x_throw(a - 2); } catch (const std::exception&) { r += 5; throw; } } catch (...) {} x_note(r); return r; }
T t_over(int a, int* p) { int r = 2; try { for (int i = 0; i < 3; ++i) { try { x_throw(a - 1); } catch (...) {} } r += x_throw(a - 1); } catch (...) {} x_note(r); return r; }
T t_rounds(int a, int* p) { int r = 8; for (int i = 0; i < 3; ++i) { try { for (int j = 0; j < 4; ++j) { r += x_throw(a + 1); } x_throw(r & 3); r -= a + 1; } catch (const std::exception&) {} } return r; }
T t_second(int a, int* p) { int r = 2; try { try { r += x_throw(2); } catch (int v) {} catch (...) {} try { x_throw(a); } catch (const char* s) { r += x_throw(2); } } catch (...) {} x_note(1); x_throw(a - 2); return r; }
T t_merge(int a, int* p) { int r = 5; try { try { if (r == a) { x_note((r & 7)); } else { x_throw(a); x_note(a - 1); } } catch (...) { x_note(0); } } catch (...) { r += r; } try { x_note(91); r += x_throw(a - 1); } catch (...) { r += 100; } return r; }
T t_plain(int a, int* p) { return x_note(a * 3); }
