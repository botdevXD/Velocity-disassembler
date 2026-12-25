#include <math.h>
#pragma intrinsic(fabs)
#define EXPORT __declspec(dllexport) __declspec(noinline)

EXPORT double t_minus(double a, double b) { return a - b; }
EXPORT double t_size(double a, double b) { return fabs(a) + b; }
EXPORT double t_passes(double a, double b) { return t_minus(a, b); }
EXPORT double t_swaps(double a, double b) { return t_minus(b, a); }
EXPORT double t_deeper(double a, double b) { return t_swaps(b, a) > b ? a : b; }
EXPORT double t_twice(double a, double b) { return t_minus(a, 1.5) + t_size(b, 2.0); }
EXPORT double t_compares(double a, double b) { return t_size(a, 1.0) > b ? 1.0 : 2.0; }
EXPORT double t_changes(double a, double b) { if (b > 1.0) a = 3.0; return t_minus(a, b); }
EXPORT double t_reuses(double a, double b) { double first = t_minus(a, 1.0); return first + t_size(b, a); }
