#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#define EXPORT extern "C" __declspec(dllexport)
#define KEEP __declspec(noinline)

enum class Color : unsigned char { Red = 1, Green, Blue = 200 };
enum Flags { kNone = 0, kFirst = 1, kSecond = -2, kBig = 0x7FFFFFFF };
struct Vec3 { float x, y, z; };
union Word { uint32_t all; uint16_t half[2]; uint8_t bytes[4]; struct { unsigned low : 3, mid : 12, high : 17; } bits; };
struct Node { Node* next; Node* prev; int value; Color color; short tags[6]; };
namespace game {
struct Shape {
    int id; const char* name;
    virtual ~Shape() {}
    virtual float area() const = 0;
    virtual int kind(int a, int b) { return a + b + id; }
};
struct Named { char label[16]; volatile long refs; };
struct Box : Shape, Named {
    Vec3 low, high; Node* head; Box* parent; double weight; void (*callback)(Box*, int); Word word; int64_t total;
    Box(int i, const char* n);
    float area() const override;
    KEEP void add(Node* n);
    KEEP int sum(int limit) const;
    KEEP Vec3 center() const;
    KEEP static Box* find(Box* list, int id);
    static int count;
};
int Box::count = 7;
Box::Box(int i, const char* n) { id = i; name = n; label[0] = 0; refs = 1; low = {0, 0, 0}; high = {1, 2, 3}; head = nullptr; parent = nullptr; weight = 1.5; callback = nullptr; word.all = 5; total = 0; ++count; }
float Box::area() const { return (high.x - low.x) * (high.y - low.y); }
void Box::add(Node* n) { n->next = head; n->prev = nullptr; if (head) head->prev = n; head = n; total += n->value; if (callback) callback(this, n->value); }
int Box::sum(int limit) const { int s = 0; for (Node* n = head; n && limit > 0; n = n->next, --limit) s += n->value * (n->color == Color::Blue ? 2 : 1) + n->tags[2]; return s; }
Vec3 Box::center() const { return {(low.x + high.x) / 2, (low.y + high.y) / 2, (low.z + high.z) / 2}; }
Box* Box::find(Box* list, int id) { while (list && list->id != id) list = list->parent; return list; }
template <class T, int N> struct Array { T items[N]; int used; KEEP T& at(int i) { return items[i < N ? i : N - 1]; } KEEP void push(const T& v) { items[used++ % N] = v; } };
}
game::Array<Vec3, 8> g_points;
Node g_nodes[4] = {{nullptr, nullptr, 3, Color::Green, {1, 2, 3}}};
const char* g_title = "subject";
static KEEP int helper(const Vec3* v, Word w) { return (int)(v->x + v->y) + w.half[1] + w.bits.mid; }
KEEP int logf(char* out, const char* fmt, ...) { va_list a; va_start(a, fmt); int n = vsnprintf(out, 64, fmt, a); va_end(a); return n; }
static KEEP int apply(int (*f)(int, void*), int n, void* ctx) { int s = 0; for (int i = 0; i < n; ++i) s += f(i, ctx); return s; }
EXPORT int __stdcall useBox(game::Box* b, Node* n, int limit) { b->add(n); return b->sum(limit) + game::Box::count; }
EXPORT float __fastcall centerOf(const game::Box* b, float scale) { Vec3 c = b->center(); return (c.x + c.y + c.z) * scale; }
EXPORT int makeBox(int id, char* out) {
    game::Box b(id, g_title);
    Node n = {nullptr, nullptr, id, Color::Blue, {4, 5, 6}};
    b.add(&n);
    b.word.bits.mid = 9;
    int r = helper(&b.high, b.word) + b.kind(1, 2) + (int)b.area();
    return logf(out, "%s %d %d", b.name, r, b.sum(3)) + apply([](int i, void* c) { return i * *(int*)c; }, 4, &id);
}
EXPORT int points(const Vec3& v, Color c) { g_points.push(v); return (int)g_points.at(3).y + (int)c + g_nodes[1].value; }
EXPORT size_t join(const std::vector<std::string>& v) { std::string s; for (auto& x : v) { s += x; s += ','; } return s.size(); }
EXPORT int64_t wide(int64_t a, uint8_t b, int16_t c, uint64_t d, double e, float f, Flags g) { return a * b + c - (int64_t)d + (int64_t)(e * f) + g; }
EXPORT game::Box* find(game::Box* b, int id) { return game::Box::find(b, id); }
