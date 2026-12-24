#include <windows.h>
#include <exception>
#include <new>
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
T x_open(int* p, int v) { *p = v; x_note(3000 + v); return v; }
T x_close(int* p) { return x_note(4000 + *p); }

struct Note { int id; Note(int v) { x_open(&id, v); } ~Note() { x_close(&id); } };
struct Big { Note a, b; int c; Big(int v) : a(v), b(v + 1), c(x_throw(v)) {} };

T t_flag(int a, int* p) { Note n(5); x_throw(a); return n.id; }
T t_order(int a, int* p) { Note n(1); x_throw(a); Note m(2); x_throw(a - 1); Note k(3); x_throw(a - 2); return n.id + m.id + k.id; }
T t_scope(int a, int* p) { int r = 1; { Note n(a); r += x_throw(a); } x_note(r); { Note m(9); r += x_throw(a - 1); } return r; }
T t_round(int a, int* p) { int r = 0; for (int i = 0; i < 4; ++i) { Note n(i + 10); r += x_throw(i == a ? 1 : 0); r += n.id; } return r; }
T t_try(int a, int* p) { int r = 2; try { Note n(6); r = 3; x_throw(a); r = 4; } catch (int v) { r += v; } x_note(r); return r; }
T t_outer(int a, int* p) { int r = 2; Note n(6); try { x_throw(a); r = 4; } catch (int v) { r += v; x_throw(a + 1); } x_note(r); return r + n.id; }
T t_handler(int a, int* p) { int r = 2; try { x_throw(a); } catch (...) { Note n(8); r = 5; x_throw(a - 1); r = 6; } x_note(r); return r; }
T t_both(int a, int* p) { int r = 0; try { Note n(1); try { Note m(2); x_throw(a); r = 1; } catch (const char* s) { Note k(3); r = s[0]; x_throw(a - 2); } x_throw(a - 1); r += 2; } catch (...) { x_note(r); r += 50; } return r; }
T t_maybe(int a, int* p) { int r = a; if (a & 1) { Note n(4); r += x_throw(a); } else { Note m(7); r += x_throw(a) + m.id; } x_note(r); return r; }
T t_leave(int a, int* p) { Note n(5); if (a == 0) return 3; x_throw(a); if (a > 4) return 8; Note m(6); return x_throw(a - 1); }
T t_member(int a, int* p) { Big b(a); x_note(b.c); return b.a.id + b.b.id; }
T t_heap(int a, int* p) { Big* b = new (p) Big(a); int r = b->c; b->~Big(); return r; }
T t_state(int a, int* p) { int s = 1; Note n(s); s = 2; x_throw(a); s = 3; Note m(s); x_throw(a - 1); s = 4; return s; }
T t_plain(int a, int* p) { Note n(a); return n.id * 2; }
#ifdef _WIN32
T t_finally(int a, int* p) { int r = 1; __try { r = 2; r += x_touch(p); r = 3; } __finally { x_note(r); r += 10; } return r; }
T t_abnormal(int a, int* p) { int r = 1; __try { r += x_touch(p); } __finally { x_note(AbnormalTermination() ? 70 : 60); x_note(r); } return r; }
T t_inside(int a, int* p) { int r = 1; __try { __try { r = 2; x_touch(p); r = 3; } __finally { x_note(r); r = 4; } } __except (EXCEPTION_EXECUTE_HANDLER) { r += 100; } return r; }
T t_nest(int a, int* p) { int r = 1; __try { r = 5; __try { x_touch(p); r = 6; } __finally { x_note(r + 1); } x_note(30); } __finally { x_note(r + 2); } return r; }
T t_early(int a, int* p) { int r = 1; __try { if (a == 2) return 9; x_touch(p); r = a; } __finally { x_note(r + 5); } return r; }
T t_repeat(int a, int* p) { int r = 0; for (int i = 0; i < 3; ++i) { __try { r += x_touch(p); if (i == a) break; } __finally { x_note(i); } } return r; }
#endif
