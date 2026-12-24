#include "core/Demangle.h"
#include <algorithm>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#ifdef _WIN32
#include <windows.h>
#include <dbghelp.h>
#pragma comment(lib, "dbghelp.lib")
#else
#include "core/Undecorate.h"
#endif

namespace velocity_dism {
namespace {

enum class NK : unsigned char {
    Name, Nested, Local, Templ, Args, Pack, ArgPack, Expansion, Forward, Special, SpecialSub, CtorDtor, Conversion, Abi,
    Pointer, Ref, ToMember, Qual, Vendor, Array, FnType, Encoding, Elaborated, Vector, PostQual, Closure, Unnamed, Dot,
    CtorVtable, Structured, Noexcept, DynExcept, EnableIf, LiteralOp, LocalStr, BitInt,
    Binary, Prefix, Postfix, Member, Index, IndexRange, Cond, NamedCast, Enclosing, CastTo, SizeofPack, CallEx, NewEx, DeleteEx, Conv, InitList,
    Braced, BracedRange, Fold, Throw, Bool, StringLit, LambdaEx, EnumLit, IntLit, FloatLit, FnParam, FullName, NoPackExp, PtrToMemberConv, Subobject
};

enum Prec { Primary, PostfixP, Unary, CastP, PtrMem, Mult, Additive, Shift, Spaceship, Relational, Equality, AndP, XorP, IorP, AndIf, OrIf, Conditional, Assign, Comma, Default };

struct Node;
using Nodes = std::vector<Node*>;

struct Node {
    NK   k = NK::Name;
    Prec prec = Primary;
    int  cv = 0;
    int  ref = 0;
    bool flag = false, flag2 = false;
    std::string s, s2;
    Node *a = nullptr, *b = nullptr, *c = nullptr, *d = nullptr;
    Nodes v, v2;
    mutable bool busy = false;
};

struct Out {
    std::string s;
    unsigned packIndex = UINT_MAX, packMax = UINT_MAX;
    int  gt = 1;
    bool ida = false;
    bool local = false;
    int  depth = 0;
    bool full = false;
    char back() const { return s.empty() ? 0 : s.back(); }
    void open(char c = '(') { ++gt; s += c; }
    void close(char c = ')') { --gt; s += c; }
    Out& operator<<(const char* t) { s += t; return *this; }
    Out& operator<<(const std::string& t) { s += t; return *this; }
};

template <class T> struct Swap {
    T& r; T old;
    Swap(T& x, T now) : r(x), old(x) { r = now; }
    ~Swap() { r = old; }
};

void left(const Node* n, Out& o);
void right(const Node* n, Out& o);
void print(const Node* n, Out& o) { left(n, o); right(n, o); }

const Node* syntax(const Node* n, Out& o) {
    for (int i = 0; n && i < 64; ++i) {
        if (n->k == NK::Forward && n->a) { n = n->a; continue; }
        if (n->k == NK::Pack) {
            if (o.packMax == UINT_MAX) { o.packMax = (unsigned)n->v.size(); o.packIndex = 0; }
            if (o.packIndex < n->v.size()) { n = n->v[o.packIndex]; continue; }
        }
        break;
    }
    return n;
}
bool isArray(const Node* n, Out& o) { n = syntax(n, o); return n && (n->k == NK::Array || (n->k == NK::Qual && isArray(n->a, o))); }
bool isFunction(const Node* n, Out& o) { n = syntax(n, o); return n && (n->k == NK::FnType || n->k == NK::Encoding || (n->k == NK::Qual && isFunction(n->a, o))); }
bool hasRight(const Node* n, Out& o) {
    n = syntax(n, o);
    if (!n) return false;
    switch (n->k) {
        case NK::Array: case NK::FnType: case NK::Encoding: return true;
        case NK::Pointer: case NK::Ref: case NK::Qual: case NK::Vendor: return hasRight(n->a, o);
        case NK::ToMember: return hasRight(n->b, o);
        default: return false;
    }
}

void commas(const Nodes& v, Out& o) {
    bool first = true;
    for (const Node* n : v) {
        const size_t before = o.s.size();
        if (!first) o << (o.ida ? "," : ", ");
        const size_t after = o.s.size();
        print(n, o);
        if (o.s.size() == after) { o.s.resize(before); continue; }
        first = false;
    }
}
void operand(const Node* n, Out& o, Prec p = Default, bool strictlyWorse = false) {
    const bool paren = (unsigned)n->prec >= (unsigned)p + (strictlyWorse ? 1u : 0u);
    if (paren) o.open();
    print(n, o);
    if (paren) o.close();
}
void quals(int cv, Out& o) {
    if (cv & 1) o << " const";
    if (cv & 2) o << " volatile";
    if (cv & 4) o << " restrict";
}
void refs(int r, Out& o) { if (r == 1) o << " &"; if (r == 2) o << " &&"; }

void gap(Out& o, bool tight = false) {
    const auto ends = [&](const char* w) { const size_t n = std::strlen(w); return o.s.size() > n && o.s.compare(o.s.size() - n, n, w) == 0; };
    if (!tight && (isalnum((unsigned char)o.back()) || o.back() == '_' || o.back() == '>' || o.back() == '\'') && !ends(" const") && !ends(" volatile")) o << " ";
}
void star(Out& o, const char* what, bool tight) {
    if (o.ida) gap(o, tight);
    o << what;
}

std::string baseName(const Node* n, bool ida) {
    if (!n) return {};
    switch (n->k) {
        case NK::Name: case NK::FullName: return n->s;
        case NK::Nested: case NK::Local: return baseName(n->b, ida);
        case NK::Templ: case NK::Abi: case NK::Forward: return baseName(n->a, ida);
        case NK::SpecialSub: return n->s;
        case NK::Qual: return baseName(n->a, ida);
        case NK::Closure: case NK::Unnamed: return {};
        default: { if (!ida) return {}; Out o; o.ida = true; print(n, o); return o.s; }
    }
}

bool isDestructor(const Node* n) {
    while (n && (n->k == NK::Nested || n->k == NK::Local)) n = n->b;
    while (n && n->k == NK::Abi) n = n->a;
    return n && n->k == NK::CtorDtor && n->flag;
}

struct Deep { Out& o; Deep(Out& x) : o(x) { if (++o.depth > 400 || o.s.size() > 60000) o.full = true; } ~Deep() { --o.depth; } };

int collapse(const Node*& n, Out& o, const Node** inner = nullptr) {
    int r = n->ref;
    const Node* t = n->a;
    for (int i = 0; i < 64; ++i) {
        const Node* q = syntax(t, o);
        if (!q || q->k != NK::Ref) break;
        r = std::min(r, q->ref);
        if (inner) *inner = q;
        t = q->a;
    }
    n = t;
    return r;
}

void templateArgs(const Node* n, Out& o) {
    Swap<int> gt(o.gt, 0);
    o << "<";
    commas(n->v, o);
    o << ">";
}

void left(const Node* n, Out& o) {
    if (!n) return;
    Deep deep(o);
    if (o.full) return;
    switch (n->k) {
        case NK::Name: case NK::FullName:
            if (!o.ida) o << n->s;
            else if (n->s == "(anonymous namespace)") o << "`anonymous namespace'";
            else if (n->flag && n->s.compare(0, 9, "unsigned ") == 0 && n->s[9] != '_') o << "u" << n->s.substr(9);
            else o << n->s;
            break;
        case NK::Special:
            if (o.ida && n->s.size() > 4 && n->s.back() == ' ' && n->s != "typename ") o << "`" << n->s.substr(0, n->s.size() - 1) << "'";
            else o << n->s;
            print(n->a, o);
            break;
        case NK::CtorVtable: o << (o.ida ? "`construction vtable for'" : "construction vtable for "); print(n->a, o); o << "-in-"; print(n->b, o); break;
        case NK::Nested:
            if (o.ida && n->a->k == NK::Name && n->a->s == "std" && n->b->k == NK::Name && n->b->s.compare(0, 2, "__") == 0 && n->b->s.size() > 2 && isdigit((unsigned char)n->b->s[2])) { o << "std"; break; }
            print(n->a, o); o << "::"; print(n->b, o); break;
        case NK::Local: { Swap<bool> in(o.local, true); print(n->a, o); } o << "::"; print(n->b, o); break;
        case NK::LocalStr: o << "string literal"; break;
        case NK::Templ: {
            const size_t at = o.s.size();
            print(n->a, o);
            print(n->b, o);
            static const std::string kLong = "std::basic_string<char,std::char_traits<char>,std::allocator<char>>";
            if (o.ida && o.s.size() - at == kLong.size() && o.s.compare(at, std::string::npos, kLong) == 0) o.s.replace(at, std::string::npos, "std::string");
            break;
        }
        case NK::Args: templateArgs(n, o); break;
        case NK::ArgPack: commas(n->v, o); break;
        case NK::Pack:
            if (o.packMax == UINT_MAX) { o.packMax = (unsigned)n->v.size(); o.packIndex = 0; }
            if (o.packIndex < n->v.size()) left(n->v[o.packIndex], o);
            break;
        case NK::Expansion: {
            Swap<unsigned> i(o.packIndex, UINT_MAX), m(o.packMax, UINT_MAX);
            const size_t at = o.s.size();
            print(n->a, o);
            if (o.packMax == UINT_MAX) { o << "..."; return; }
            if (o.packMax == 0) { o.s.resize(at); return; }
            for (unsigned k = 1, e = o.packMax; k < e && !o.full; ++k) { o << (o.ida ? "," : ", "); o.packIndex = k; print(n->a, o); }
            break;
        }
        case NK::Forward: if (!n->a || n->busy) return; { Swap<bool> b(n->busy, true); left(n->a, o); } break;
        case NK::SpecialSub: o << n->s2; break;
        case NK::CtorDtor: if (n->flag) o << "~"; o << baseName(n->a, o.ida); break;
        case NK::Conversion: o << "operator "; print(n->a, o); break;
        case NK::LiteralOp: o << "operator\"\" "; print(n->a, o); break;
        case NK::Abi: print(n->a, o); if (!o.ida) o << "[abi:" << n->s << "]"; break;
        case NK::Pointer:
            left(n->a, o);
            if (isArray(n->a, o)) { if (o.ida) gap(o); else o << " "; }
            if (isArray(n->a, o) || isFunction(n->a, o)) o << "(*"; else star(o, "*", n->flag);
            break;
        case NK::Ref: {
            if (n->busy) return;
            Swap<bool> b(n->busy, true);
            const Node *t = n, *inner = n;
            const int r = collapse(t, o, &inner);
            if (!t) return;
            left(t, o);
            const bool wrap = isArray(t, o) || isFunction(t, o);
            if (isArray(t, o)) { if (o.ida) gap(o); else o << " "; }
            if (wrap) o << "(";
            if (o.ida && n->flag2 && !wrap && (o.back() == '*' || o.back() == '}')) o << " ";
            star(o, r == 1 ? "&" : "&&", inner->flag || wrap);
            break;
        }
        case NK::ToMember:
            left(n->b, o);
            o << (isArray(n->b, o) || isFunction(n->b, o) ? "(" : " ");
            print(n->a, o);
            o << "::*";
            break;
        case NK::Qual: left(n->a, o); quals(n->cv, o); break;
        case NK::Vendor: print(n->a, o); o << " " << n->s; if (n->b) print(n->b, o); break;
        case NK::PostQual: left(n->a, o); o << n->s; break;
        case NK::Array: left(n->a, o); break;
        case NK::FnType: left(n->a, o); o << " "; break;
        case NK::Encoding:
            if (n->a && !o.ida) { left(n->a, o); if (!hasRight(n->a, o)) o << " "; }
            print(n->b, o);
            if (o.ida && n->cv & 1 && o.s.size() > 10 && o.s.compare(o.s.size() - 10, 10, "operator()") == 0 && o.local) o << " const";
            break;
        case NK::Elaborated: o << n->s << " "; print(n->a, o); break;
        case NK::Vector: print(n->a, o); o << " vector["; if (n->b) print(n->b, o); o << "]"; break;
        case NK::BitInt: if (!n->flag) o << "unsigned "; o << "_BitInt("; print(n->a, o); o << ")"; break;
        case NK::Closure:
            if (o.ida) { o << "{lambda("; if (n->v.empty()) o << "void"; else commas(n->v, o); o << ")#" << std::to_string(n->s.empty() ? 1 : std::atoi(n->s.c_str()) + 2) << "}"; break; }
            o << "'lambda" << n->s << "'";
            if (!n->v2.empty()) { Swap<int> gt(o.gt, 0); o << "<"; commas(n->v2, o); o << ">"; }
            o.open(); commas(n->v, o); o.close();
            break;
        case NK::Unnamed: o << "'unnamed" << n->s << "'"; break;
        case NK::Dot: print(n->a, o); if (o.ida) o << " [clone " << n->s << "]"; else o << " (" << n->s << ")"; break;
        case NK::Structured: o.open('['); commas(n->v, o); o.close(']'); break;
        case NK::Noexcept: o << "noexcept"; o.open(); operand(n->a, o); o.close(); break;
        case NK::DynExcept: o << "throw"; o.open(); commas(n->v, o); o.close(); break;
        case NK::EnableIf: o << " [enable_if:"; commas(n->v, o); o << "]"; break;

        case NK::Binary: {
            const bool all = o.gt == 0 && (n->s == ">" || n->s == ">>");
            if (all) o.open();
            const bool assign = n->prec == Assign;
            operand(n->a, o, assign ? OrIf : n->prec, !assign);
            if (n->s != ",") o << " ";
            o << n->s << " ";
            operand(n->b, o, n->prec, assign);
            if (all) o.close();
            break;
        }
        case NK::Prefix: o << n->s; operand(n->a, o, n->prec); break;
        case NK::Postfix: operand(n->a, o, n->prec, true); o << n->s; break;
        case NK::Member: operand(n->a, o, n->prec, true); o << n->s; operand(n->b, o, n->prec, false); break;
        case NK::Index: operand(n->a, o, n->prec); o.open('['); operand(n->b, o); o.close(']'); break;
        case NK::Cond: operand(n->a, o, n->prec); o << " ? "; operand(n->b, o); o << " : "; operand(n->c, o, Assign, true); break;
        case NK::NamedCast: { o << n->s; { Swap<int> gt(o.gt, 0); o << "<"; left(n->a, o); right(n->a, o); o << ">"; } o.open(); operand(n->b, o); o.close(); break; }
        case NK::Enclosing: o << n->s; o.open(); operand(n->a, o); o.close(); o << n->s2; break;
        case NK::CastTo: o.open(); print(n->a, o); o.close(); operand(n->b, o, CastP); break;
        case NK::SizeofPack: { o << "sizeof..."; o.open(); Node e; e.k = NK::Expansion; e.a = n->a; left(&e, o); o.close(); break; }
        case NK::CallEx: operand(n->a, o); o.open(); commas(n->v, o); o.close(); break;
        case NK::NewEx:
            if (n->flag) o << "::";
            o << "new";
            if (n->flag2) o << "[]";
            if (!n->v.empty()) { o.open(); commas(n->v, o); o.close(); }
            o << " ";
            print(n->a, o);
            if (!n->v2.empty()) { o.open(); commas(n->v2, o); o.close(); }
            break;
        case NK::DeleteEx: if (n->flag) o << "::"; o << "delete"; if (n->flag2) o << "[]"; o << " "; print(n->a, o); break;
        case NK::Conv: o.open(); print(n->a, o); o.close(); o.open(); commas(n->v, o); o.close(); break;
        case NK::InitList: if (n->a) print(n->a, o); o << "{"; commas(n->v, o); o << "}"; break;
        case NK::Braced:
            if (n->flag) { o.open('['); print(n->a, o); o.close(']'); } else { o << "."; print(n->a, o); }
            if (n->b->k != NK::Braced && n->b->k != NK::BracedRange) o << " = ";
            print(n->b, o);
            break;
        case NK::BracedRange:
            o.open('['); print(n->a, o); o << " ... "; print(n->b, o); o.close(']');
            if (n->c->k != NK::Braced && n->c->k != NK::BracedRange) o << " = ";
            print(n->c, o);
            break;
        case NK::Fold: {
            const auto pack = [&] { o.open(); Node e; e.k = NK::Expansion; e.a = n->a; print(&e, o); o.close(); };
            o.open();
            if (!n->flag || n->b) { if (n->flag) operand(n->b, o, CastP, true); else pack(); o << " " << n->s << " "; }
            o << "...";
            if (n->flag || n->b) { o << " " << n->s << " "; if (n->flag) pack(); else operand(n->b, o, CastP, true); }
            o.close();
            break;
        }
        case NK::Throw: o << "throw "; print(n->a, o); break;
        case NK::Bool: o << (n->flag ? "true" : "false"); break;
        case NK::StringLit: o << "\"<"; print(n->a, o); o << ">\""; break;
        case NK::LambdaEx: o << "[]"; if (n->a->k == NK::Closure) { o.open(); commas(n->a->v, o); o.close(); } o << "{...}"; break;
        case NK::EnumLit: o.open(); print(n->a, o); o.close(); if (n->s[0] == 'n') o << "-" << n->s.substr(1); else o << n->s; break;
        case NK::IntLit:
            if (n->s2.size() > 3) { o.open(); if (o.ida && n->s2.compare(0, 9, "unsigned ") == 0 && n->s2[9] != '_') o << "u" << n->s2.substr(9); else o << n->s2; o.close(); }
            if (n->s[0] == 'n') o << "-" << n->s.substr(1); else o << n->s;
            if (n->s2.size() <= 3) o << n->s2;
            break;
        case NK::FloatLit: o << n->s; break;
        case NK::FnParam: o << "fp" << n->s; break;
        case NK::Subobject: print(n->a, o); o << ".<"; print(n->b, o); o << " at offset " << (n->s.empty() ? "0" : n->s[0] == 'n' ? "-" + n->s.substr(1) : n->s) << ">"; break;
        default: break;
    }
}

void right(const Node* n, Out& o) {
    if (!n) return;
    Deep deep(o);
    if (o.full) return;
    switch (n->k) {
        case NK::Pack: if (o.packIndex < n->v.size()) right(n->v[o.packIndex], o); break;
        case NK::Forward: if (!n->a || n->busy) return; { Swap<bool> b(n->busy, true); right(n->a, o); } break;
        case NK::Pointer: if (isArray(n->a, o) || isFunction(n->a, o)) o << ")"; right(n->a, o); break;
        case NK::Ref: {
            if (n->busy) return;
            Swap<bool> b(n->busy, true);
            const Node* t = n;
            collapse(t, o);
            if (!t) return;
            if (isArray(t, o) || isFunction(t, o)) o << ")";
            right(t, o);
            break;
        }
        case NK::ToMember: if (isArray(n->b, o) || isFunction(n->b, o)) o << ")"; right(n->b, o); break;
        case NK::Qual: right(n->a, o); break;
        case NK::Array:
            if (o.ida) gap(o); else if (o.back() != ']') o << " ";
            o << "["; if (n->b) print(n->b, o); o << "]";
            right(n->a, o);
            break;
        case NK::FnType:
            if (o.ida && o.back() == ' ') o << "()";
            o.open(); if (o.ida && n->v.empty()) o << "void"; commas(n->v, o); o.close();
            right(n->a, o);
            if (o.ida) break;
            quals(n->cv, o);
            refs(n->ref, o);
            if (n->b) { o << " "; print(n->b, o); }
            break;
        case NK::Encoding:
            o.open(); if (o.ida && n->v.empty() && !isDestructor(n->b)) o << "void"; commas(n->v, o); o.close();
            if (o.ida) break;
            if (n->a) right(n->a, o);
            quals(n->cv, o);
            refs(n->ref, o);
            if (n->c) print(n->c, o);
            break;
        default: break;
    }
}

struct Op { char enc[3]; char kind; bool flag; Prec prec; const char* name; };
const Op kOps[] = {
    {"aN", 'b', false, Assign, "operator&="}, {"aS", 'b', false, Assign, "operator="}, {"aa", 'b', false, AndIf, "operator&&"},
    {"ad", 'p', false, Unary, "operator&"}, {"an", 'b', false, AndP, "operator&"}, {"at", 'o', true, Unary, "alignof "},
    {"aw", 'N', false, Primary, "operator co_await"}, {"az", 'o', false, Unary, "alignof "}, {"cc", 'X', false, PostfixP, "const_cast"},
    {"cl", 'c', false, PostfixP, "operator()"}, {"cm", 'b', false, Comma, "operator,"}, {"co", 'p', false, Unary, "operator~"},
    {"cp", 'c', true, PostfixP, "operator()"}, {"cv", 'C', false, CastP, "operator"}, {"dV", 'b', false, Assign, "operator/="},
    {"da", 'd', true, Unary, "operator delete[]"}, {"dc", 'X', false, PostfixP, "dynamic_cast"}, {"de", 'p', false, Unary, "operator*"},
    {"dl", 'd', false, Unary, "operator delete"}, {"ds", 'm', false, PtrMem, "operator.*"}, {"dt", 'm', false, PostfixP, "operator."},
    {"dv", 'b', false, Mult, "operator/"}, {"eO", 'b', false, Assign, "operator^="}, {"eo", 'b', false, XorP, "operator^"},
    {"eq", 'b', false, Equality, "operator=="}, {"ge", 'b', false, Relational, "operator>="}, {"gt", 'b', false, Relational, "operator>"},
    {"ix", 'a', false, PostfixP, "operator[]"}, {"lS", 'b', false, Assign, "operator<<="}, {"le", 'b', false, Relational, "operator<="},
    {"ls", 'b', false, Shift, "operator<<"}, {"lt", 'b', false, Relational, "operator<"}, {"mI", 'b', false, Assign, "operator-="},
    {"mL", 'b', false, Assign, "operator*="}, {"mi", 'b', false, Additive, "operator-"}, {"ml", 'b', false, Mult, "operator*"},
    {"mm", 'P', false, PostfixP, "operator--"}, {"na", 'n', true, Unary, "operator new[]"}, {"ne", 'b', false, Equality, "operator!="},
    {"ng", 'p', false, Unary, "operator-"}, {"nt", 'p', false, Unary, "operator!"}, {"nw", 'n', false, Unary, "operator new"},
    {"oR", 'b', false, Assign, "operator|="}, {"oo", 'b', false, OrIf, "operator||"}, {"or", 'b', false, IorP, "operator|"},
    {"pL", 'b', false, Assign, "operator+="}, {"pl", 'b', false, Additive, "operator+"}, {"pm", 'm', true, PtrMem, "operator->*"},
    {"pp", 'P', false, PostfixP, "operator++"}, {"ps", 'p', false, Unary, "operator+"}, {"pt", 'm', true, PostfixP, "operator->"},
    {"qu", 'q', false, Conditional, "operator?"}, {"rM", 'b', false, Assign, "operator%="}, {"rS", 'b', false, Assign, "operator>>="},
    {"rc", 'X', false, PostfixP, "reinterpret_cast"}, {"rm", 'b', false, Mult, "operator%"}, {"rs", 'b', false, Shift, "operator>>"},
    {"sc", 'X', false, PostfixP, "static_cast"}, {"ss", 'b', false, Spaceship, "operator<=>"}, {"st", 'o', true, Unary, "sizeof "},
    {"sz", 'o', false, Unary, "sizeof "}, {"te", 'o', false, PostfixP, "typeid "}, {"ti", 'o', true, PostfixP, "typeid "},
};
const Op* findOp(char a, char b) { for (const Op& o : kOps) if (o.enc[0] == a && o.enc[1] == b) return &o; return nullptr; }

class Parser {
public:
    explicit Parser(const char* first, const char* last) : p(first), e(last) {}

    Node* parse() {
        Node* n = nullptr;
        if (eat("_Z") || eat("__Z")) {
            n = encoding();
            if (!n) return nullptr;
            if (look() == '.') { Node* d = make(NK::Dot); d->a = n; d->s.assign(p, e); p = e; n = d; }
        } else if (eat("___Z") || eat("____Z")) {
            Node* x = encoding();
            if (!x || !eat("_block_invoke")) return nullptr;
            const bool num = eat('_');
            if (number().empty() && num) return nullptr;
            if (look() == '.') p = e;
            n = special("invocation function for block in ", x);
        }
        return p == e ? n : nullptr;
    }

private:
    struct NameState { bool ctor = false, endsWithArgs = false; int cv = 0, ref = 0; size_t forwards = 0; };

    const char *p, *e;
    std::vector<std::unique_ptr<Node>> pool;
    Nodes subs, forwards;
    std::vector<Nodes> params;
    bool tryArgs = true, permitForward = false;
    size_t lambdaLevel = SIZE_MAX;
    int depth = 0;
    int synth[3] = {0, 0, 0};

    struct Guard { int& d; Guard(int& x) : d(x) { ++d; } ~Guard() { --d; } };

    Node* make(NK k) { pool.push_back(std::make_unique<Node>()); pool.back()->k = k; return pool.back().get(); }
    Node* text(std::string s) { Node* n = make(NK::Name); n->s = std::move(s); return n; }
    Node* special(const char* s, Node* a) { if (!a) return nullptr; Node* n = make(NK::Special); n->s = s; n->a = a; return n; }
    char look(size_t i = 0) const { return (size_t)(e - p) > i ? p[i] : 0; }
    bool eat(char c) { if (p != e && *p == c) { ++p; return true; } return false; }
    bool eat(const char* s) { const size_t n = std::strlen(s); if ((size_t)(e - p) >= n && !std::memcmp(p, s, n)) { p += n; return true; } return false; }
    static bool digit(char c) { return c >= '0' && c <= '9'; }

    std::string number(bool negative = false) {
        const char* t = p;
        if (negative) eat('n');
        if (!digit(look())) { p = t; return {}; }
        while (digit(look())) ++p;
        return std::string(t, p);
    }
    bool positive(size_t& n) {
        n = 0;
        if (!digit(look())) return false;
        while (digit(look())) { n = n * 10 + (*p++ - '0'); if (n > 1u << 30) return false; }
        return true;
    }
    bool seqId(size_t& n) {
        n = 0;
        if (!digit(look()) && !(look() >= 'A' && look() <= 'Z')) return false;
        for (;; ++p) {
            if (digit(look())) n = n * 36 + (*p - '0');
            else if (look() >= 'A' && look() <= 'Z') n = n * 36 + (*p - 'A') + 10;
            else return true;
            if (n > 1u << 30) return false;
        }
    }
    int cvQuals() { int q = 0; if (eat('r')) q |= 4; if (eat('V')) q |= 2; if (eat('K')) q |= 1; return q; }

    Node* encoding() {
        Guard g(depth);
        if (depth > 200) return nullptr;
        std::vector<Nodes> outer;
        outer.swap(params);
        struct Restore { Parser& me; std::vector<Nodes>& o; ~Restore() { me.params.swap(o); } } restore{*this, outer};

        if (look() == 'G' || look() == 'T') return specialName();
        const auto end = [&] { return p == e || look() == 'E' || look() == '.' || look() == '_'; };
        NameState st;
        st.forwards = forwards.size();
        Node* nm = name(&st);
        if (!nm || !resolveForwards(st)) return nullptr;
        if (end()) return nm;
        Node* attrs = nullptr;
        if (eat("Ua9enable_ifI")) {
            attrs = make(NK::EnableIf);
            while (!eat('E')) { Node* a = templateArg(); if (!a) return nullptr; attrs->v.push_back(a); }
        }
        Node* ret = nullptr;
        if (!st.ctor && st.endsWithArgs) if (!(ret = type())) return nullptr;
        Node* n = make(NK::Encoding);
        n->a = ret; n->b = nm; n->c = attrs; n->cv = st.cv; n->ref = st.ref;
        if (eat('v')) return n;
        do {
            Node* t = type();
            if (!t) return nullptr;
            n->v.push_back(t);
        } while (!end() && look() != 'Q');
        if (eat('Q')) if (!expr()) return nullptr;
        return n;
    }
    bool resolveForwards(NameState& st) {
        for (size_t i = st.forwards; i < forwards.size(); ++i) {
            const size_t k = forwards[i]->cv;
            if (params.empty() || k >= params[0].size()) return false;
            forwards[i]->a = params[0][k];
        }
        forwards.resize(std::min(forwards.size(), st.forwards));
        return true;
    }
    bool callOffset() {
        if (eat('h')) return !number(true).empty() && eat('_');
        if (eat('v')) return !number(true).empty() && eat('_') && !number(true).empty() && eat('_');
        return false;
    }
    Node* specialName() {
        if (eat("TV")) return special("vtable for ", type());
        if (eat("TT")) return special("VTT for ", type());
        if (eat("TI")) return special("typeinfo for ", type());
        if (eat("TS")) return special("typeinfo name for ", type());
        if (eat("TA")) return special("template parameter object for ", templateArg());
        if (eat("Tc")) { if (!callOffset() || !callOffset()) return nullptr; return special("covariant return thunk to ", encoding()); }
        if (eat("TC")) {
            Node* first = type();
            if (!first || number(true).empty() || !eat('_')) return nullptr;
            Node* second = type();
            if (!second) return nullptr;
            Node* n = make(NK::CtorVtable); n->a = second; n->b = first;
            return n;
        }
        if (eat("TW")) return special("thread-local wrapper routine for ", name());
        if (eat("TH")) return special("thread-local initialization routine for ", name());
        if (eat('T')) {
            const bool v = look() == 'v';
            if (!callOffset()) return nullptr;
            return special(v ? "virtual thunk to " : "non-virtual thunk to ", encoding());
        }
        if (eat("GV")) return special("guard variable for ", name());
        if (eat("GR")) {
            Node* n = name();
            if (!n) return nullptr;
            size_t k;
            const bool seq = seqId(k);
            if (!eat('_') && seq) return nullptr;
            return special("reference temporary for ", n);
        }
        if (eat("GI")) return nullptr;
        return nullptr;
    }

    Node* name(NameState* st = nullptr) {
        Guard g(depth);
        if (depth > 200) return nullptr;
        if (look() == 'N') return nested(st);
        if (look() == 'Z') return local(st);
        Node* n = nullptr;
        bool sub = false;
        if (look() == 'S' && look(1) != 't') { n = substitution(); sub = true; }
        else n = unscoped(st);
        if (!n) return nullptr;
        if (look() == 'I') {
            if (!sub) subs.push_back(n);
            Node* a = templateArgs(st != nullptr);
            if (!a) return nullptr;
            if (st) st->endsWithArgs = true;
            Node* t = make(NK::Templ); t->a = n; t->b = a;
            return t;
        }
        return sub ? nullptr : n;
    }
    Node* unscoped(NameState* st) {
        Node* scope = nullptr;
        if (eat("St")) scope = text("std");
        return unqualified(st, scope);
    }
    Node* local(NameState* st) {
        if (!eat('Z')) return nullptr;
        Node* enc = encoding();
        if (!enc || !eat('E')) return nullptr;
        Node* n = make(NK::Local);
        n->a = enc;
        if (eat('s')) { discriminator(); n->b = make(NK::LocalStr); return n; }
        std::vector<Nodes> keep = params;
        if (eat('d')) {
            number(true);
            if (!eat('_')) return nullptr;
            n->b = name(st);
            return n->b ? n : nullptr;
        }
        n->b = name(st);
        if (!n->b) return nullptr;
        discriminator();
        return n;
    }
    void discriminator() {
        if (look() != '_') return;
        const char* t = p + 1;
        if (t == e) return;
        if (digit(*t)) p = t + 1;
        else if (*t == '_') { for (++t; t != e && digit(*t); ++t) {} if (t != e && *t == '_') p = t + 1; }
    }
    Node* sourceName() {
        size_t n;
        if (!positive(n) || !n || (size_t)(e - p) < n) return nullptr;
        std::string s(p, n);
        p += n;
        return text(s.compare(0, 10, "_GLOBAL__N") == 0 ? "(anonymous namespace)" : s);
    }
    Node* unqualified(NameState* st, Node* scope) {
        eat('L');
        Node* n = nullptr;
        if (look() == 'U') n = unnamed(st);
        else if (look() >= '1' && look() <= '9') n = sourceName();
        else if (eat("DC")) {
            n = make(NK::Structured);
            do { Node* x = sourceName(); if (!x) return nullptr; n->v.push_back(x); } while (!eat('E'));
        } else if (look() == 'C' || look() == 'D') {
            if (!scope) return nullptr;
            n = ctorDtor(scope, st);
        } else n = operatorName(st);
        if (n) n = abiTags(n);
        if (n && scope) { Node* q = make(NK::Nested); q->a = scope; q->b = n; n = q; }
        return n;
    }
    Node* abiTags(Node* n) {
        while (eat('B')) {
            Node* t = sourceName();
            if (!t) return nullptr;
            Node* a = make(NK::Abi); a->a = n; a->s = t->s;
            n = a;
        }
        return n;
    }
    Node* ctorDtor(Node*& scope, NameState* st) {
        if (scope->k == NK::SpecialSub) scope = expandSub(scope);
        if (eat('C')) {
            const bool inherited = eat('I');
            if (look() < '1' || look() > '5') return nullptr;
            ++p;
            if (st) st->ctor = true;
            if (inherited && !name(st)) return nullptr;
            Node* n = make(NK::CtorDtor); n->a = scope;
            return n;
        }
        if (look() == 'D' && (look(1) == '0' || look(1) == '1' || look(1) == '2' || look(1) == '4' || look(1) == '5')) {
            p += 2;
            if (st) st->ctor = true;
            Node* n = make(NK::CtorDtor); n->a = scope; n->flag = true;
            return n;
        }
        return nullptr;
    }
    Node* expandSub(const Node* s) {
        Node* n = make(NK::FullName);
        n->s = s->s;
        if (s->s2 == "std::allocator" || s->s2 == "std::basic_string") { Node* q = make(NK::Nested); q->a = text("std"); q->b = text(s->s2.substr(5)); return q; }
        Node* q = make(NK::Nested); q->a = text("std");
        Node* full = text(s->s + "<char, std::char_traits<char>" + (s->s == "basic_string" ? ", std::allocator<char>>" : ">"));
        Node* t = make(NK::Templ); t->a = text(s->s); t->b = text(full->s.substr(s->s.size()));
        q->b = t;
        return q;
    }
    Node* unnamed(NameState* st) {
        if (st) params.clear();
        if (eat("Ut")) {
            Node* n = make(NK::Unnamed);
            n->s = number();
            return eat('_') ? n : nullptr;
        }
        if (eat("Ul")) {
            const size_t level = params.size();
            Swap<size_t> lam(lambdaLevel, level);
            struct Pop { std::vector<Nodes>& v; size_t n; ~Pop() { if (v.size() > n) v.resize(n); } } pop{params, level};
            Node* n = make(NK::Closure);
            params.push_back({});
            while (look() == 'T' && std::strchr("yptnk", look(1)) && look(1)) {
                Node* d = paramDecl(&params.back());
                if (!d) return nullptr;
                n->v2.push_back(d);
            }
            if (n->v2.empty()) params.pop_back();
            if (eat('Q')) if (!expr()) return nullptr;
            if (!eat('v')) {
                do { Node* t = type(); if (!t) return nullptr; n->v.push_back(t); } while (look() != 'E' && look() != 'Q');
            }
            if (eat('Q')) if (!expr()) return nullptr;
            if (!eat('E')) return nullptr;
            n->s = number();
            return eat('_') ? n : nullptr;
        }
        if (eat("Ub")) { number(); return eat('_') ? text("'block-literal'") : nullptr; }
        return nullptr;
    }
    Node* paramDecl(Nodes* into) {
        const auto invent = [&](int kind) {
            static const char* const kNames[3] = {"$T", "$N", "$TT"};
            const int i = synth[kind]++;
            Node* n = text(kNames[kind] + (i ? std::to_string(i - 1) : std::string()));
            if (into) into->push_back(n);
            return n;
        };
        if (eat("Ty")) { Node* n = invent(0); return special("typename ", n); }
        if (eat("Tk")) { Node* c = name(); if (!c) return nullptr; Node* n = invent(0); Node* r = make(NK::Vendor); r->a = c; r->s = n->s; return r; }
        if (eat("Tn")) { Node* n = invent(1); Node* t = type(); if (!t) return nullptr; Node* r = make(NK::Vendor); r->a = t; r->s = n->s; return r; }
        if (eat("Tt")) {
            Node* n = invent(2);
            Nodes inner;
            Node* r = make(NK::Closure);
            while (!eat('E')) { Node* d = paramDecl(&inner); if (!d) return nullptr; r->v2.push_back(d); }
            Node* a = make(NK::Args); a->v = r->v2;
            Node* t = make(NK::Vendor); t->a = special("template", a); t->s = "typename " + n->s;
            return t;
        }
        if (eat("Tp")) {
            Node* d = paramDecl(into);
            if (!d) return nullptr;
            if (d->k == NK::Special) { Node* q = text("typename..."); Node* r = make(NK::Vendor); r->a = q; r->s = d->a->s; return r; }
            Node* r = make(NK::Vendor); r->a = make(NK::PostQual); r->a->a = d->a; r->a->s = "..."; r->s = d->s; return r;
        }
        return nullptr;
    }
    Node* operatorName(NameState* st) {
        if (const Op* op = findOp(look(), look(1))) {
            p += 2;
            if (op->kind == 'C') {
                Swap<bool> t(tryArgs, false), f(permitForward, permitForward || st != nullptr);
                Node* ty = type();
                if (!ty) return nullptr;
                if (st) st->ctor = true;
                Node* n = make(NK::Conversion); n->a = ty;
                return n;
            }
            if (op->kind == 'X' || op->kind == 'o' || !std::strcmp(op->name, "operator.") || !std::strcmp(op->name, "operator.*")) return nullptr;
            return text(op->name);
        }
        if (eat("li")) { Node* s = sourceName(); if (!s) return nullptr; Node* n = make(NK::LiteralOp); n->a = s; return n; }
        if (look() == 'v' && digit(look(1))) {
            p += 2;
            Node* s = sourceName();
            if (!s) return nullptr;
            Node* n = make(NK::Conversion); n->a = s;
            return n;
        }
        return nullptr;
    }
    Node* nested(NameState* st) {
        if (!eat('N')) return nullptr;
        if (eat('H')) { }
        const int cv = cvQuals();
        const int ref = eat('O') ? 2 : eat('R') ? 1 : 0;
        if (st) { st->cv = cv; st->ref = ref; }
        Node* so = nullptr;
        while (!eat('E')) {
            if (p == e) return nullptr;
            if (st) st->endsWithArgs = false;
            if (look() == 'T') {
                if (so) return nullptr;
                so = templateParam();
            } else if (look() == 'I') {
                if (!so) return nullptr;
                Node* a = templateArgs(st != nullptr);
                if (!a || so->k == NK::Templ) return nullptr;
                if (st) st->endsWithArgs = true;
                Node* t = make(NK::Templ); t->a = so; t->b = a;
                so = t;
            } else if (look() == 'D' && (look(1) == 't' || look(1) == 'T')) {
                if (so) return nullptr;
                so = decltypeOf();
            } else if (look() == 'S') {
                Node* s = nullptr;
                if (look(1) == 't') { p += 2; s = text("std"); }
                else s = substitution();
                if (!s || so) return nullptr;
                so = s;
                continue;
            } else {
                if (look() == 'M') { ++p; continue; }
                so = unqualified(st, so);
            }
            if (!so) return nullptr;
            subs.push_back(so);
            eat('M');
        }
        if (!so || subs.empty()) return nullptr;
        subs.pop_back();
        return so;
    }

    Node* substitution() {
        if (!eat('S')) return nullptr;
        if (look() >= 'a' && look() <= 'z') {
            Node* n = make(NK::SpecialSub);
            switch (look()) {
                case 'a': n->s = "allocator"; n->s2 = "std::allocator"; break;
                case 'b': n->s = "basic_string"; n->s2 = "std::basic_string"; break;
                case 'd': n->s = "basic_iostream"; n->s2 = "std::iostream"; break;
                case 'i': n->s = "basic_istream"; n->s2 = "std::istream"; break;
                case 'o': n->s = "basic_ostream"; n->s2 = "std::ostream"; break;
                case 's': n->s = "basic_string"; n->s2 = "std::string"; break;
                default: return nullptr;
            }
            ++p;
            Node* t = abiTags(n);
            if (t && t != n) subs.push_back(t);
            return t;
        }
        size_t i = 0;
        if (!eat('_')) { if (!seqId(i) || !eat('_')) return nullptr; ++i; }
        return i < subs.size() ? subs[i] : nullptr;
    }
    Node* templateParam() {
        if (!eat('T')) return nullptr;
        size_t level = 0, i = 0;
        if (eat('L')) { if (!positive(level) || !eat('_')) return nullptr; ++level; }
        if (!eat('_')) { if (!positive(i) || !eat('_')) return nullptr; ++i; }
        if (permitForward && level == 0) {
            Node* n = make(NK::Forward); n->cv = (int)i;
            forwards.push_back(n);
            return n;
        }
        if (level >= params.size() || i >= params[level].size()) {
            if (lambdaLevel == level && level <= params.size()) {
                if (level == params.size()) params.push_back({});
                while (params[level].size() <= i) params[level].push_back(text("auto"));
                return params[level][i];
            }
            return nullptr;
        }
        return params[level][i];
    }
    Node* templateArgs(bool tag) {
        if (!eat('I')) return nullptr;
        Guard g(depth);
        if (depth > 200) return nullptr;
        if (tag) { params.clear(); params.push_back({}); }
        Node* n = make(NK::Args);
        while (!eat('E')) {
            if (p == e) return nullptr;
            if (tag) {
                std::vector<Nodes> keep;
                keep.swap(params);
                Node* a = templateArg();
                params.swap(keep);
                if (!a) return nullptr;
                n->v.push_back(a);
                Node* entry = a;
                if (a->k == NK::ArgPack) { entry = make(NK::Pack); entry->v = a->v; }
                if (params.empty()) params.push_back({});
                params[0].push_back(entry);
            } else {
                Node* a = templateArg();
                if (!a) return nullptr;
                n->v.push_back(a);
            }
            if (eat('Q')) { if (!expr() || !eat('E')) return nullptr; break; }
        }
        return n;
    }
    Node* templateArg() {
        switch (look()) {
            case 'X': { ++p; Node* x = expr(); return x && eat('E') ? x : nullptr; }
            case 'J': {
                ++p;
                Node* n = make(NK::ArgPack);
                while (!eat('E')) { Node* a = templateArg(); if (!a) return nullptr; n->v.push_back(a); }
                return n;
            }
            case 'L':
                if (look(1) == 'Z') { p += 2; Node* x = encoding(); return x && eat('E') ? x : nullptr; }
                return primary();
            case 'T':
                if (look(1) && std::strchr("yptnk", look(1))) {
                    Nodes none;
                    if (!paramDecl(&none)) return nullptr;
                    return templateArg();
                }
                return type();
            default: return type();
        }
    }

    bool shortForm() const { return look() == 'S' && (look(1) == '_' || digit(look(1)) || (look(1) >= 'A' && look(1) <= 'Z')); }

    Node* builtin(const char* s) { ++p; Node* n = text(s); n->flag = true; return n; }
    Node* type() {
        Guard g(depth);
        if (depth > 200) return nullptr;
        Node* r = nullptr;
        switch (look()) {
            case 'r': case 'V': case 'K': {
                size_t q = 0;
                if (look(q) == 'r') ++q;
                if (look(q) == 'V') ++q;
                if (look(q) == 'K') ++q;
                if (look(q) == 'F' || (look(q) == 'D' && look(q + 1) && std::strchr("oOwx", look(q + 1)))) { r = functionType(); break; }
                r = qualified();
                break;
            }
            case 'U': r = qualified(); break;
            case 'v': return builtin("void");
            case 'w': return builtin("wchar_t");
            case 'b': return builtin("bool");
            case 'c': return builtin("char");
            case 'a': return builtin("signed char");
            case 'h': return builtin("unsigned char");
            case 's': return builtin("short");
            case 't': return builtin("unsigned short");
            case 'i': return builtin("int");
            case 'j': return builtin("unsigned int");
            case 'l': return builtin("long");
            case 'm': return builtin("unsigned long");
            case 'x': return builtin("long long");
            case 'y': return builtin("unsigned long long");
            case 'n': return builtin("__int128");
            case 'o': return builtin("unsigned __int128");
            case 'f': return builtin("float");
            case 'd': return builtin("double");
            case 'e': return builtin("long double");
            case 'g': return builtin("__float128");
            case 'z': return builtin("...");
            case 'u': {
                ++p;
                Node* s = sourceName();
                if (!s) return nullptr;
                if (eat('I')) { Node* t = type(); if (!t || !eat('E')) return nullptr; Node* n = make(NK::Enclosing); n->s = s->s; n->a = t; return n; }
                r = s;
                break;
            }
            case 'D':
                switch (look(1)) {
                    case 'd': p += 2; return text("decimal64");
                    case 'e': p += 2; return text("decimal128");
                    case 'f': p += 2; return text("decimal32");
                    case 'h': p += 2; return text("half");
                    case 'F': { p += 2; std::string n = number(); if (n.empty()) return nullptr; if (eat('b')) return text("std::bfloat" + n + "_t"); return eat('_') ? text("_Float" + n) : nullptr; }
                    case 'B': case 'U': {
                        const bool sgn = look(1) == 'B';
                        p += 2;
                        Node* w = nullptr;
                        if (digit(look())) w = text(number()); else w = expr();
                        if (!w || !eat('_')) return nullptr;
                        Node* n = make(NK::BitInt); n->a = w; n->flag = sgn;
                        return n;
                    }
                    case 'i': p += 2; return text("char32_t");
                    case 's': p += 2; return text("char16_t");
                    case 'u': p += 2; return text("char8_t");
                    case 'a': p += 2; return text("auto");
                    case 'c': p += 2; return text("decltype(auto)");
                    case 'n': p += 2; return text("std::nullptr_t");
                    case 't': case 'T': r = decltypeOf(); break;
                    case 'v': r = vectorType(); break;
                    case 'p': { p += 2; Node* c = type(); if (!c) return nullptr; r = make(NK::Expansion); r->a = c; break; }
                    case 'o': case 'O': case 'w': case 'x': r = functionType(); break;
                    default: return nullptr;
                }
                break;
            case 'F': r = functionType(); break;
            case 'A': r = arrayType(); break;
            case 'M': {
                ++p;
                Node* c = type();
                Node* m = c ? type() : nullptr;
                if (!m) return nullptr;
                r = make(NK::ToMember); r->a = c; r->b = m;
                break;
            }
            case 'T':
                if (look(1) == 's' || look(1) == 'u' || look(1) == 'e') { r = name1(); break; }
                r = templateParam();
                if (!r) return nullptr;
                if (tryArgs && look() == 'I') {
                    subs.push_back(r);
                    Node* a = templateArgs(false);
                    if (!a) return nullptr;
                    Node* t = make(NK::Templ); t->a = r; t->b = a;
                    r = t;
                }
                break;
            case 'P': { ++p; const bool abbreviated = shortForm(); Node* t = type(); if (!t) return nullptr; r = make(NK::Pointer); r->a = t; r->flag = abbreviated; break; }
            case 'R': case 'O': { const int k = *p++ == 'R' ? 1 : 2; const bool abbreviated = shortForm(), param = look() == 'T'; Node* t = type(); if (!t) return nullptr; r = make(NK::Ref); r->a = t; r->ref = k; r->flag = abbreviated; r->flag2 = param; break; }
            case 'C': { ++p; Node* t = type(); if (!t) return nullptr; r = make(NK::PostQual); r->a = t; r->s = " complex"; break; }
            case 'G': { ++p; Node* t = type(); if (!t) return nullptr; r = make(NK::PostQual); r->a = t; r->s = " imaginary"; break; }
            case 'S':
                if (look(1) != 't') {
                    Node* s = substitution();
                    if (!s) return nullptr;
                    if (tryArgs && look() == 'I') {
                        Node* a = templateArgs(false);
                        if (!a) return nullptr;
                        r = make(NK::Templ); r->a = s; r->b = a;
                        break;
                    }
                    return s;
                }
                r = name1();
                break;
            default: r = name1(); break;
        }
        if (r) subs.push_back(r);
        return r;
    }
    Node* name1() {
        const char* kind = eat("Ts") ? "struct" : eat("Tu") ? "union" : eat("Te") ? "enum" : nullptr;
        Node* n = name();
        if (!n || !kind) return n;
        Node* x = make(NK::Elaborated); x->s = kind; x->a = n;
        return x;
    }
    Node* qualified() {
        if (eat('U')) {
            Node* q = sourceName();
            if (!q) return nullptr;
            Node* a = nullptr;
            if (look() == 'I' && !(a = templateArgs(false))) return nullptr;
            Node* t = qualified();
            if (!t) return nullptr;
            Node* n = make(NK::Vendor); n->a = t; n->s = q->s; n->b = a;
            return n;
        }
        const int cv = cvQuals();
        Node* t = type();
        if (!t || !cv) return t;
        Node* n = make(NK::Qual); n->a = t; n->cv = cv;
        return n;
    }
    Node* functionType() {
        Node* n = make(NK::FnType);
        n->cv = cvQuals();
        if (eat("Do")) n->b = text("noexcept");
        else if (eat("DO")) { Node* x = expr(); if (!x || !eat('E')) return nullptr; n->b = make(NK::Noexcept); n->b->a = x; }
        else if (eat("Dw")) { n->b = make(NK::DynExcept); while (!eat('E')) { Node* t = type(); if (!t) return nullptr; n->b->v.push_back(t); } }
        eat("Dx");
        if (!eat('F')) return nullptr;
        eat('Y');
        if (!(n->a = type())) return nullptr;
        for (;;) {
            if (eat('E')) break;
            if (eat('v')) continue;
            if (eat("RE")) { n->ref = 1; break; }
            if (eat("OE")) { n->ref = 2; break; }
            Node* t = type();
            if (!t) return nullptr;
            n->v.push_back(t);
        }
        return n;
    }
    Node* arrayType() {
        ++p;
        Node* n = make(NK::Array);
        if (digit(look())) { n->b = text(number()); if (!eat('_')) return nullptr; }
        else if (!eat('_')) { if (!(n->b = expr()) || !eat('_')) return nullptr; }
        n->a = type();
        return n->a ? n : nullptr;
    }
    Node* vectorType() {
        p += 2;
        Node* n = make(NK::Vector);
        if (look() >= '1' && look() <= '9') {
            n->b = text(number());
            if (!eat('_')) return nullptr;
            if (eat('p')) { n->a = text("pixel"); return n; }
            return (n->a = type()) ? n : nullptr;
        }
        if (!eat('_')) { if (!(n->b = expr()) || !eat('_')) return nullptr; }
        return (n->a = type()) ? n : nullptr;
    }
    Node* decltypeOf() {
        p += 2;
        Node* x = expr();
        if (!x || !eat('E')) return nullptr;
        Node* n = make(NK::Enclosing); n->s = "decltype"; n->a = x;
        return n;
    }

    Node* intLit(const char* suffix) {
        std::string v = number(true);
        if (v.empty() || !eat('E')) return nullptr;
        Node* n = make(NK::IntLit); n->s = v; n->s2 = suffix;
        return n;
    }
    Node* floatLit(int digits, char kind) {
        if (e - p <= digits) return nullptr;
        for (int i = 0; i < digits; ++i) if (!digit(p[i]) && !(p[i] >= 'a' && p[i] <= 'f')) return nullptr;
        const std::string h(p, digits);
        p += digits;
        if (!eat('E')) return nullptr;
        char buf[64] = "";
        const unsigned long long bits = std::strtoull(h.substr(0, 16).c_str(), nullptr, 16);
        if (kind == 'f') { float f; const unsigned u = (unsigned)bits; std::memcpy(&f, &u, 4); std::snprintf(buf, sizeof buf, "%af", f); }
        else if (kind == 'd') { double d; std::memcpy(&d, &bits, 8); std::snprintf(buf, sizeof buf, "%a", d); }
        else std::snprintf(buf, sizeof buf, "0x%sL", h.c_str());
        Node* n = make(NK::FloatLit); n->s = buf;
        return n;
    }
    Node* primary() {
        if (!eat('L')) return nullptr;
        switch (look()) {
            case 'w': ++p; return intLit("wchar_t");
            case 'b':
                if (eat("b0E") || eat("b1E")) { Node* n = make(NK::Bool); n->flag = p[-2] == '1'; return n; }
                return nullptr;
            case 'c': ++p; return intLit("char");
            case 'a': ++p; return intLit("signed char");
            case 'h': ++p; return intLit("unsigned char");
            case 's': ++p; return intLit("short");
            case 't': ++p; return intLit("unsigned short");
            case 'i': ++p; return intLit("");
            case 'j': ++p; return intLit("u");
            case 'l': ++p; return intLit("l");
            case 'm': ++p; return intLit("ul");
            case 'x': ++p; return intLit("ll");
            case 'y': ++p; return intLit("ull");
            case 'n': ++p; return intLit("__int128");
            case 'o': ++p; return intLit("unsigned __int128");
            case 'f': ++p; return floatLit(8, 'f');
            case 'd': ++p; return floatLit(16, 'd');
            case 'e': ++p; return floatLit(20, 'e');
            case '_': if (eat("_Z")) { Node* n = encoding(); return n && eat('E') ? n : nullptr; } return nullptr;
            case 'A': { Node* t = type(); if (!t || !eat('E')) return nullptr; Node* n = make(NK::StringLit); n->a = t; return n; }
            case 'D': if (eat("Dn") && (eat('0'), eat('E'))) return text("nullptr"); return nullptr;
            case 'T': return nullptr;
            case 'U': { Node* t = unnamed(nullptr); if (!t || !eat('E')) return nullptr; Node* n = make(NK::LambdaEx); n->a = t; return n; }
            default: {
                Node* t = type();
                if (!t) return nullptr;
                std::string v = number(true);
                if (!v.empty()) {
                    if (!eat('E')) return nullptr;
                    Node* n = make(NK::EnumLit); n->a = t; n->s = v;
                    return n;
                }
                return eat('E') ? t : nullptr;
            }
        }
    }
    Node* unresolvedType() {
        Node* n = nullptr;
        if (look() == 'T') { n = templateParam(); if (n) subs.push_back(n); return n; }
        if (look() == 'D') { n = decltypeOf(); if (n) subs.push_back(n); return n; }
        return substitution();
    }
    Node* simpleId() {
        Node* s = sourceName();
        if (!s) return nullptr;
        if (look() == 'I') { Node* a = templateArgs(false); if (!a) return nullptr; Node* t = make(NK::Templ); t->a = s; t->b = a; return t; }
        return s;
    }
    Node* baseUnresolved() {
        if (digit(look())) return simpleId();
        if (eat("dn")) {
            Node* n = make(NK::CtorDtor);
            n->flag = true;
            n->a = digit(look()) ? simpleId() : unresolvedType();
            if (!n->a) return nullptr;
            Node* t = make(NK::Special); t->s = "~"; t->a = n->a;
            return t;
        }
        eat("on");
        Node* o = operatorName(nullptr);
        if (!o) return nullptr;
        if (look() == 'I') { Node* a = templateArgs(false); if (!a) return nullptr; Node* t = make(NK::Templ); t->a = o; t->b = a; return t; }
        return o;
    }
    Node* join(Node* a, Node* b) { if (!a) return b; if (!b) return nullptr; Node* n = make(NK::Nested); n->a = a; n->b = b; return n; }
    Node* unresolvedName(bool global) {
        Node* so = nullptr;
        if (eat("srN")) {
            so = unresolvedType();
            if (!so) return nullptr;
            if (look() == 'I') { Node* a = templateArgs(false); if (!a) return nullptr; Node* t = make(NK::Templ); t->a = so; t->b = a; so = t; }
            while (!eat('E')) { Node* q = simpleId(); if (!q) return nullptr; so = join(so, q); }
            return join(so, baseUnresolved());
        }
        if (!eat("sr")) {
            so = baseUnresolved();
            return so && global ? special("::", so) : so;
        }
        if (digit(look())) {
            do {
                Node* q = simpleId();
                if (!q) return nullptr;
                so = so ? join(so, q) : global ? special("::", q) : q;
            } while (!eat('E'));
        } else {
            so = unresolvedType();
            if (!so) return nullptr;
            if (look() == 'I') { Node* a = templateArgs(false); if (!a) return nullptr; Node* t = make(NK::Templ); t->a = so; t->b = a; so = t; }
        }
        return join(so, baseUnresolved());
    }
    Node* bracedExpr() {
        if (look() == 'd') {
            if (look(1) == 'i') { p += 2; Node* f = sourceName(); Node* i = f ? bracedExpr() : nullptr; if (!i) return nullptr; Node* n = make(NK::Braced); n->a = f; n->b = i; return n; }
            if (look(1) == 'x') { p += 2; Node* f = expr(); Node* i = f ? bracedExpr() : nullptr; if (!i) return nullptr; Node* n = make(NK::Braced); n->a = f; n->b = i; n->flag = true; return n; }
            if (look(1) == 'X') { p += 2; Node* a = expr(); Node* b = a ? expr() : nullptr; Node* i = b ? bracedExpr() : nullptr; if (!i) return nullptr; Node* n = make(NK::BracedRange); n->a = a; n->b = b; n->c = i; return n; }
        }
        return expr();
    }
    Node* foldExpr() {
        ++p;
        const char kind = look();
        if (!kind || !std::strchr("lLrR", kind)) return nullptr;
        ++p;
        const Op* op = findOp(look(), look(1));
        if (!op || !(op->kind == 'b' || (op->kind == 'm' && op->name[std::strlen(op->name) - 1] == '*'))) return nullptr;
        p += 2;
        Node* pack = expr();
        Node* init = nullptr;
        if (!pack) return nullptr;
        if (kind == 'L' || kind == 'R') { if (!(init = expr())) return nullptr; }
        const bool isLeft = kind == 'l' || kind == 'L';
        if (isLeft && init) std::swap(pack, init);
        Node* n = make(NK::Fold); n->a = pack; n->b = init; n->flag = isLeft; n->s = op->name + 8;
        return n;
    }
    Node* binaryOf(const Op* op, Node* a, Node* b) { if (!a || !b) return nullptr; Node* n = make(NK::Binary); n->a = a; n->b = b; n->s = op->name + 8; n->prec = op->prec; return n; }
    Node* expr() {
        Guard g(depth);
        if (depth > 200) return nullptr;
        const bool global = eat("gs");
        if (const Op* op = findOp(look(), look(1))) {
            p += 2;
            const std::string sym = op->name[0] == 'o' && !std::strncmp(op->name, "operator", 8) ? op->name + 8 : op->name;
            switch (op->kind) {
                case 'b': { Node* a = expr(); Node* b = a ? expr() : nullptr; return binaryOf(op, a, b); }
                case 'p': { Node* a = expr(); if (!a) return nullptr; Node* n = make(NK::Prefix); n->s = sym; n->a = a; n->prec = op->prec; return n; }
                case 'P': {
                    if (eat('_')) { Node* a = expr(); if (!a) return nullptr; Node* n = make(NK::Prefix); n->s = sym; n->a = a; n->prec = op->prec; return n; }
                    Node* a = expr(); if (!a) return nullptr; Node* n = make(NK::Postfix); n->s = sym; n->a = a; n->prec = op->prec; return n;
                }
                case 'a': { Node* a = expr(); Node* b = a ? expr() : nullptr; if (!b) return nullptr; Node* n = make(NK::Index); n->a = a; n->b = b; n->prec = op->prec; return n; }
                case 'm': { Node* a = expr(); Node* b = a ? expr() : nullptr; if (!b) return nullptr; Node* n = make(NK::Member); n->a = a; n->b = b; n->s = sym; n->prec = op->prec; return n; }
                case 'n': {
                    Node* n = make(NK::NewEx); n->flag = global; n->flag2 = op->flag; n->prec = op->prec;
                    while (!eat('_')) { Node* x = expr(); if (!x) return nullptr; n->v.push_back(x); }
                    if (!(n->a = type())) return nullptr;
                    const bool init = eat("pi");
                    while (!eat('E')) { if (!init) return nullptr; Node* x = expr(); if (!x) return nullptr; n->v2.push_back(x); }
                    return n;
                }
                case 'd': { Node* x = expr(); if (!x) return nullptr; Node* n = make(NK::DeleteEx); n->a = x; n->flag = global; n->flag2 = op->flag; n->prec = op->prec; return n; }
                case 'c': {
                    Node* n = make(NK::CallEx); n->prec = op->prec;
                    if (!(n->a = expr())) return nullptr;
                    while (!eat('E')) { Node* x = expr(); if (!x) return nullptr; n->v.push_back(x); }
                    return n;
                }
                case 'C': {
                    Node* t = nullptr;
                    { Swap<bool> tr(tryArgs, false); t = type(); }
                    if (!t) return nullptr;
                    Node* n = make(NK::Conv); n->a = t; n->prec = op->prec;
                    const bool many = eat('_');
                    while (!eat('E')) { Node* x = expr(); if (!x) return nullptr; n->v.push_back(x); if (!many) break; }
                    return n;
                }
                case 'q': { Node* a = expr(); Node* b = a ? expr() : nullptr; Node* c = b ? expr() : nullptr; if (!c) return nullptr; Node* n = make(NK::Cond); n->a = a; n->b = b; n->c = c; n->prec = op->prec; return n; }
                case 'X': { Node* t = type(); Node* x = t ? expr() : nullptr; if (!x) return nullptr; Node* n = make(NK::NamedCast); n->s = op->name; n->a = t; n->b = x; n->prec = op->prec; return n; }
                case 'o': { Node* x = op->flag ? type() : expr(); if (!x) return nullptr; Node* n = make(NK::Enclosing); n->s = op->name; n->a = x; n->prec = op->prec; return n; }
                default: return nullptr;
            }
        }
        if (digit(look())) return unresolvedName(global);
        if (look() == 'L') return primary();
        if (look() == 'T') return templateParam();
        if (look() == 'f') {
            if (look(1) == 'p' || (look(1) == 'L' && digit(look(2)))) {
                if (eat("fpT")) return text("this");
                if (eat("fp")) { cvQuals(); Node* n = make(NK::FnParam); n->s = number(); return eat('_') ? n : nullptr; }
                p += 2;
                number();
                if (!eat('p')) return nullptr;
                cvQuals();
                Node* n = make(NK::FnParam); n->s = number();
                return eat('_') ? n : nullptr;
            }
            return foldExpr();
        }
        if (eat("il")) { Node* n = make(NK::InitList); while (!eat('E')) { Node* x = bracedExpr(); if (!x) return nullptr; n->v.push_back(x); } return n; }
        if (eat("mc")) { Node* t = type(); if (!t) return nullptr; Node* x = expr(); if (!x) return nullptr; number(true); return eat('E') ? x : nullptr; }
        if (eat("nx")) { Node* x = expr(); if (!x) return nullptr; Node* n = make(NK::Enclosing); n->s = "noexcept "; n->a = x; n->prec = Unary; return n; }
        if (eat("so")) {
            Node* n = make(NK::Subobject);
            if (!(n->b = type()) || !(n->a = expr())) return nullptr;
            n->s = number(true);
            while (eat('_')) number();
            eat('p');
            return eat('E') ? n : nullptr;
        }
        if (eat("sp")) { Node* x = expr(); if (!x) return nullptr; Node* n = make(NK::Expansion); n->a = x; return n; }
        if (eat("sZ")) {
            if (look() == 'T') { Node* t = templateParam(); if (!t) return nullptr; Node* n = make(NK::SizeofPack); n->a = t; return n; }
            Node* f = expr();
            if (!f) return nullptr;
            Node* n = make(NK::Enclosing); n->s = "sizeof... "; n->a = f; return n;
        }
        if (eat("sP")) { Node* pk = make(NK::ArgPack); while (!eat('E')) { Node* a = templateArg(); if (!a) return nullptr; pk->v.push_back(a); } Node* n = make(NK::Enclosing); n->s = "sizeof... "; n->a = pk; return n; }
        if (eat("tl")) { Node* n = make(NK::InitList); if (!(n->a = type())) return nullptr; while (!eat('E')) { Node* x = bracedExpr(); if (!x) return nullptr; n->v.push_back(x); } return n; }
        if (eat("tr")) return text("throw");
        if (eat("tw")) { Node* x = expr(); if (!x) return nullptr; Node* n = make(NK::Throw); n->a = x; return n; }
        if (look() == 'u') {
            ++p;
            Node* s = sourceName();
            if (!s) return nullptr;
            const bool uuidof = s->s == "__uuidof";
            Node* n = make(NK::CallEx); n->a = s;
            if (uuidof) { if (eat('t')) { n->v.push_back(type()); } else if (eat('z')) n->v.push_back(expr()); if (n->v.empty() || !n->v[0]) return nullptr; return n; }
            while (!eat('E')) { Node* a = templateArg(); if (!a) return nullptr; n->v.push_back(a); }
            return n;
        }
        return unresolvedName(global);
    }
};

std::string printed(const Node* n, bool ida) {
    Out o;
    o.ida = ida;
    print(n, o);
    if (o.full) return {};
    return o.s;
}

}

bool isMangled(const char* s) {
    if (s[0] == '?') return s[1] != 0;
    int u = 0;
    while (s[u] == '_') ++u;
    return u >= 1 && u <= 4 && s[u] == 'Z' && (isupper((unsigned char)s[u + 1]) || isdigit((unsigned char)s[u + 1]) || islower((unsigned char)s[u + 1]));
}

std::string demangleLikeLlvm(const std::string& s) {
    Parser p(s.data(), s.data() + s.size());
    const Node* n = p.parse();
    return n ? printed(n, false) : s;
}

#ifdef _WIN32

static std::mutex g_dbghelp;

static std::string undecorated(const std::string& s, DWORD flags) {
    char buf[8192];
    const std::lock_guard<std::mutex> lock(g_dbghelp);
    return UnDecorateSymbolName(s.c_str(), buf, sizeof buf, flags) && s != buf ? buf : "";
}

static constexpr DWORD kNoTags = 0x8000;
static std::string nameOnly(const std::string& s) { return undecorated(s, UNDNAME_NAME_ONLY | UNDNAME_NO_MS_KEYWORDS | kNoTags); }
static std::string withReturn(const std::string& s) { return undecorated(s, UNDNAME_NO_ACCESS_SPECIFIERS | UNDNAME_NO_MEMBER_TYPE | UNDNAME_NO_MS_KEYWORDS | UNDNAME_NO_ALLOCATION_LANGUAGE); }
static std::string withoutReturn(const std::string& s) {
    return undecorated(s, UNDNAME_NO_ACCESS_SPECIFIERS | UNDNAME_NO_MEMBER_TYPE | UNDNAME_NO_MS_KEYWORDS | UNDNAME_NO_FUNCTION_RETURNS |
                              UNDNAME_NO_THISTYPE | UNDNAME_NO_ALLOCATION_LANGUAGE | UNDNAME_NO_THROW_SIGNATURES | kNoTags);
}

#else

static std::string nameOnly(const std::string& s) { return undecorate(s, {.nameOnly = true}); }
static std::string withReturn(const std::string& s) { return undecorate(s, {.returns = true, .tags = true}); }
static std::string withoutReturn(const std::string& s) { return undecorate(s, {}); }

#endif

char returnOfMicrosoft(const char* s) {
    if (std::strncmp(s, "??1", 3) == 0 || std::strncmp(s, "??_D", 4) == 0 || std::strncmp(s, "??3", 3) == 0 || std::strncmp(s, "??_V", 4) == 0) return 'v';
    if (s[0] == '?' && s[1] == '?') return 0;
    const std::string whole = withReturn(s);
    const char* p = whole.c_str();
    for (const char* w : {"static ", "virtual "}) if (std::strncmp(p, w, std::strlen(w)) == 0) p += std::strlen(w);
    if (!std::strchr(p, '(')) return 0;
    return !std::strncmp(p, "void ", 5) && p[5] != '*' ? 'v' : !std::strncmp(p, "float ", 6) && p[6] != '*' ? 'f' : !std::strncmp(p, "double ", 7) && p[7] != '*' ? 'd' : 0;
}

static bool demangleMicrosoft(const std::string& s, Demangled& out) {
    const auto close = [](std::string t) {
        for (size_t i = t.find("> >"); i != std::string::npos; i = t.find("> >", i)) t.erase(i + 1, 1);
        return t;
    };
    out.name = close(nameOnly(s));
    if (out.name.empty()) return false;
    out.full = close(withoutReturn(s));
    if (out.full.empty()) out.full = out.name;
    if (const size_t at = s.compare(0, 4, "??_7") == 0 ? out.full.find("'{for `") : std::string::npos; at != std::string::npos && out.name.find("'{for `") == std::string::npos) out.name += out.full.substr(at + 1);
    out.function = out.full.back() == ')' || out.full.find(")const") != std::string::npos;
    if (out.full.size() > 6 && out.full.compare(out.full.size() - 6, 6, ")const") == 0) out.full.resize(out.full.size() - 5);
    return true;
}

bool demangle(const std::string& s, Demangled& out) {
    out = {};
    if (!isMangled(s.c_str())) return false;
    if (s[0] == '?') return demangleMicrosoft(s, out);
    Parser p(s.data(), s.data() + s.size());
    const Node* n = p.parse();
    if (!n) return false;
    out.full = printed(n, true);
    if (out.full.empty()) return false;
    const Node* f = n->k == NK::Dot ? n->a : n;
    if (f->k == NK::Encoding) {
        out.function = true;
        out.name = printed(f->b, true);
        for (const Node* a : f->v) {
            out.params.push_back(printed(a, true));
        }
    } else out.name = printed(f, true);
    if (n->k == NK::Dot) {
        std::string part = n->s;
        std::replace(part.begin(), part.end(), '.', '_');
        out.name += part;
    }
    if (out.name.empty()) out.name = out.full;
    return true;
}

}
