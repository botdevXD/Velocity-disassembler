#include <math.h>
#include <stdlib.h>
#include <string.h>
#define T __declspec(dllexport) __declspec(noinline)
typedef struct Item { double x, y; float f; int n; float list[8]; struct Item* next; } Item;

T float  f_floor(float f) { int i = (int)f; return (float)(f < (float)i ? i - 1 : i); }
T float  f_snap(float x) { return (float)(int)(x * 0.65f); }
T float  f_percent(int a, int b) { return (float)(a * 100 / b); }
T float  f_root(float x) { int i; memcpy(&i, &x, 4); i = 0x5F3759DF - (i >> 1); memcpy(&x, &i, 4); return x; }
T double f_half(double x) { return x * 0.5; }
T double f_size(double x) { return fabs(x); }
T double f_flip(double x) { return -x; }
T double f_below(double x) { return -fabs(x); }
T float  f_sizef(float x) { return (float)fabs(x); }
T float  f_flipf(float x) { return -x; }
T double f_tail(Item* p) { return f_half(p->y); }
T double f_deeper(Item* p) { p->n = 3; return f_tail(p); }
T float  f_find(Item* p, int id) { for (; p; p = p->next) if (p->n == id) return p->f; return -1.0f; }
T float  f_sum(Item* p, int n) { float s = 0; for (int i = 0; i < n; ++i) s += p->list[i]; return s; }

T int    i_add(int a, Item* p) { p->x = p->x * 2.0; return a + 1; }
T int    i_one(Item* p) { p->x += p->y; return 1; }
T int    i_early(int a, Item* p) { if (a > 5) return a; p->x = p->x * 2.0; return a * 3; }
T int    i_divide(int a, Item* p) { p->x = p->x * p->y; return p->n / a; }
T int    i_round(double d) { return (int)(d + 0.5); }
T Item*  i_self(Item* p) { p->x = p->y * 3.0; return p; }
T int    i_ignores(Item* p) { f_half(p->x); p->f = 2; return p->n; }
