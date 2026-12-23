#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <typeinfo>
#include <vector>

#define KEEP __declspec(noinline)
#define API extern "C" __declspec(dllexport)

namespace {
struct Hidden { virtual ~Hidden() {} virtual int f() { return 1; } int x = 1; };
struct HiddenChild : Hidden { int f() override { return 2; } };
}

namespace shapes {
struct Shape { virtual ~Shape() {} virtual int area() = 0; int id = 3; };
struct Named { virtual const char* name() { return "named"; } virtual ~Named() {} int n = 4; };
struct Empty {};
struct Plain { int a = 1, b = 2; };
struct Square : Shape { int area() override { return id * id; } };
struct Label : Shape, Named { int area() override { return n; } };
struct Deep : Label { int area() override { return n + 1; } const char* name() override { return "deep"; } };
struct WithEmpty : Empty, Shape { int area() override { return 7; } };
struct WithPlain : Plain, Shape { int area() override { return a + b; } };
struct EmptyBetween : Shape, Empty, Named { int area() override { return 8; } };
namespace inner {
struct Shape : shapes::Shape { int area() override { return 9; } };
struct Both : Shape, shapes::Named { int area() override { return 10; } };
}
}

struct Left : shapes::Square { virtual int left() { return 1; } int l = 1; };
struct Right : shapes::Square { virtual int right() { return 2; } int r = 2; };
struct Twice : Left, Right { int left() override { return 3; } };
struct Third { virtual int third() { return 3; } int t = 3; };
struct Three : Left, Right, Third { int third() override { return 4; } };

struct Root { virtual int root() { return 1; } virtual ~Root() {} int v = 1; };
struct VirtualA : virtual Root { int root() override { return 2; } int a = 2; };
struct VirtualB : virtual Root { virtual int own() { return 3; } int b = 3; };
struct Diamond : VirtualA, VirtualB { int root() override { return 4; } int d = 4; };
struct Other { virtual int other() { return 5; } int o = 5; };
struct Mixed : Other, virtual Root, virtual Third { int root() override { return 6; } int third() override { return 7; } int m = 6; };
struct Deeper : Mixed, Diamond { int root() override { return 8; } int other() override { return 9; } };

template <class T> struct Box { virtual T get() { return T(); } virtual ~Box() {} T value{}; };
template <class A, class B> struct Pair : Box<A>, Box<B> { virtual A first() { return Box<A>::get(); } };
template <class T, int N> struct Sized : Box<T> { T get() override { return T(N); } };
template <class T> struct Holder { struct Inside : Box<T> { T get() override { return T(2); } }; };
struct Call : Box<int (*)(const char*, shapes::Shape&)>, Box<const std::vector<int>*> { };

struct Trouble : std::runtime_error { Trouble() : std::runtime_error("trouble") {} int code = 5; };
struct Worse : Trouble, shapes::Named { Worse() {} };

template <class T> KEEP int use(T* p) { static volatile int sink; sink += (int)(size_t)p & 1; return (int)typeid(*p).hash_code() ^ sink; }

API int s_make(int n) {
    int s = 0;
    switch (n) {
        case 0: { auto* p = new shapes::Square; s = use<shapes::Shape>(p); delete p; break; }
        case 1: { auto* p = new shapes::Label; s = use<shapes::Named>(p); delete p; break; }
        case 2: { auto* p = new shapes::Deep; s = use(p); delete p; break; }
        case 3: { auto* p = new shapes::WithEmpty; s = use(p); delete p; break; }
        case 4: { auto* p = new shapes::WithPlain; s = use(p); delete p; break; }
        case 5: { auto* p = new shapes::EmptyBetween; s = use(p); delete p; break; }
        case 6: { auto* p = new shapes::inner::Both; s = use(p); delete p; break; }
        case 7: { auto* p = new Twice; s = use(p); break; }
        case 8: { auto* p = new Three; s = use(p); break; }
        case 9: { auto* p = new Diamond; s = use(p); delete p; break; }
        case 10: { auto* p = new Mixed; s = use(p); break; }
        case 11: { auto* p = new Deeper; s = use(p); break; }
        case 12: { auto* p = new Pair<int, double>; s = use(p); break; }
        case 13: { auto* p = new Sized<std::vector<int>, 3>; s = use(p); delete p; break; }
        case 14: { auto* p = new Holder<Box<char>*>; s = use(p); auto* q = new Holder<int>::Inside; s += use(q); break; }
        case 15: { auto* p = new Call; s = use(p); break; }
        case 16: { auto* p = new HiddenChild; s = use<Hidden>(p); delete p; break; }
        case 17: { struct Local : Third { int third() override { return 11; } }; auto* p = new Local; s = use(p); break; }
        case 18: { auto* p = new Pair<std::vector<Box<int>*>, Box<std::vector<Box<int>*>>>; s = use(p); break; }
        case 19: { auto* p = new VirtualA; s = use(p); delete p; auto* q = new VirtualB; s += use(q); delete q; break; }
    }
    return s;
}

API int s_throw(int n) {
    try {
        if (n == 1) throw Trouble();
        if (n == 2) throw Worse();
        if (n == 3) throw 5;
        if (n == 4) throw "text";
        if (n == 5) throw std::string("text");
        if (n == 6) throw static_cast<const shapes::Plain*>(nullptr);
        if (n == 7) throw std::make_shared<int>(3);
        if (n == 8) throw std::out_of_range("range");
    } catch (const Trouble& t) { return t.code;
    } catch (const std::exception& e) { return (int)e.what()[0];
    } catch (int i) { return i;
    } catch (...) { return -1; }
    return 0;
}

API int s_cast(shapes::Shape* p) {
    if (auto* n = dynamic_cast<shapes::Named*>(p)) return n->n;
    if (auto* t = dynamic_cast<Left*>(p)) return t->l;
    return typeid(*p) == typeid(shapes::Square);
}

API int s_stream(int n) {
    std::stringstream s;
    s << n << ' ' << 1.5;
    std::function<int(int)> f = [n](int x) { return x + n; };
    std::shared_ptr<shapes::Shape> p = std::make_shared<shapes::Square>();
    return (int)s.str().size() + f(3) + p->area();
}
