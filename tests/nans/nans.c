#include <math.h>
#define EXPORT __declspec(dllexport)
EXPORT int t_self(double x, double y) { return x != x; }
EXPORT int t_branch(double x, double y) { if (y != y) return 5; return x < 1.0 ? 9 : 3; }
EXPORT int t_guard(double x, double y) { if (isnan(x)) return 0; return x * 2.0 > y ? 4 : 6; }
EXPORT int t_either(double x, double y) { return isnan(x) || isnan(y); }
EXPORT int t_single(double x, double y) { float f = (float)x; return f != f ? 1 : f > 2.0f; }
EXPORT int t_after(double x, double y) { if (x >= y) return 3; if (x != x) return 5; return 9; }
EXPORT int t_same(double x, double y) { return x == y || (x != x && y != y); }
EXPORT int t_equal(double x, double y) { if (x == y) return 1; return 2; }
EXPORT int t_differs(double x, double y) { return x != y; }
EXPORT int t_zero(double x, double y) { if (x != 0.0) return 1; return 2; }
