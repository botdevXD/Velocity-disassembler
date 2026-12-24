#include "core/Undecorate.h"
#include <cstdlib>
#include <cstring>
#include <utility>
#include <vector>

namespace velocity_dism {
namespace {

struct Bad {};

struct Type {
    std::string left, right;
    bool call = false;
    std::string text() const { return left + right; }
};

const char* const kPlain[] = {"signed char", "char", "unsigned char", "short", "unsigned short", "int", "unsigned int", "long", "unsigned long", nullptr, "float", "double", "long double"};
const char* const kOperators[] = {"operator new", "operator delete", "operator=", "operator>>", "operator<<", "operator!", "operator==", "operator!="};
const char* const kLetters[] = {"operator[]", "operator", "operator->", "operator*", "operator++", "operator--", "operator-", "operator+", "operator&", "operator->*", "operator/", "operator%", "operator<",
                                "operator<=", "operator>", "operator>=", "operator,", "operator()", "operator~", "operator^", "operator|", "operator&&", "operator||", "operator*=", "operator+=", "operator-="};
const char* const kMoreDigits[] = {"operator/=", "operator%=", "operator>>=", "operator<<=", "operator&=", "operator|=", "operator^=", "`vftable'", "`vbtable'", "`vcall'"};
const char* const kMoreLetters[] = {"`typeof'", "`local static guard'", "`string'", "`vbase destructor'", "`vector deleting destructor'", "`default constructor closure'", "`scalar deleting destructor'",
                                    "`vector constructor iterator'", "`vector destructor iterator'", "`vector vbase constructor iterator'", "`virtual displacement map'", "`eh vector constructor iterator'",
                                    "`eh vector destructor iterator'", "`eh vector vbase constructor iterator'", "`copy constructor closure'", "`udt returning'", nullptr, nullptr, "`local vftable'",
                                    "`local vftable constructor closure'", "operator new[]", "operator delete[]", "`omni callsig'", "`placement delete closure'", "`placement delete[] closure'", nullptr};
const char* const kLastLetters[] = {"`managed vector constructor iterator'", "`managed vector destructor iterator'", "`eh vector copy constructor iterator'", "`eh vector vbase copy constructor iterator'",
                                    "`dynamic initializer for '", "`dynamic atexit destructor for '", "`vector copy constructor iterator'", "`vector vbase copy constructor iterator'",
                                    "`managed vector copy constructor iterator'", "`local static thread guard'", "operator \"\" ", "operator co_await", "operator<=>"};

class Reader {
public:
    Reader(const std::string& s, const Undecorated& how) : p_(s.data()), end_(s.data() + s.size()), how_(how) {}

    std::string symbol() {
        const Deeper d(*this);
        need('?');
        if (peek() == '$' && !(peek(1) == 'S' && peek(2) >= '0' && peek(2) <= '9')) { --p_; return scopes(templated(nullptr)); }
        Name n = name();
        if (n.kind == Name::String) { p_ = end_; return "`string'"; }
        if (how_.nameOnly && !inner_ && n.kind != Name::Conversion) return n.text;
        const std::string s = typed(n);
        if (!inner_ && p_ != end_) throw Bad();
        return how_.nameOnly ? n.text : s;
    }

private:
    struct Deeper {
        Reader& r;
        explicit Deeper(Reader& x) : r(x) { if (++r.depth_ > 200) throw Bad(); }
        ~Deeper() { --r.depth_; }
    };
    struct Name {
        enum Kind { Usual, String, Structor, Conversion, Table, Typeless } kind = Usual;
        std::string text, head, args;
    };
    struct Tables { std::vector<std::string> names; std::vector<Type> types; };

    char peek(size_t n = 0) const { return n < (size_t)(end_ - p_) ? p_[n] : 0; }
    char next() { if (p_ == end_) throw Bad(); return *p_++; }
    bool take(char c) { if (peek() != c) return false; ++p_; return true; }
    bool take(const char* s) { const size_t n = std::strlen(s); if ((size_t)(end_ - p_) < n || std::memcmp(p_, s, n)) return false; p_ += n; return true; }
    void need(char c) { if (!take(c)) throw Bad(); }

    static std::string joined(const std::string& a, const std::string& b) { return a.empty() ? b : b.empty() ? a : a + " " + b; }
    static std::string qualified(const std::string& a, const std::string& cv) { return cv.empty() || a.ends_with(cv) ? a : joined(a, cv); }
    static std::string glued(bool call, const std::string& a, const std::string& b) { return call && !a.empty() && (a.back() == '*' || a.back() == '&') ? a + b : joined(a, b); }
    static std::string closed(const std::string& s) { return s + (!s.empty() && s.back() == '>' ? " >" : ">"); }

    std::string digits(bool& minus) {
        minus = take('?');
        const char c = peek();
        if (c >= '0' && c <= '9') { ++p_; return std::to_string(c - '0' + 1); }
        unsigned long long v = 0;
        for (int i = 0; i < 17; ++i) {
            const char x = next();
            if (x == '@') return std::to_string(v);
            if (x < 'A' || x > 'P') throw Bad();
            v = v << 4 | (unsigned)(x - 'A');
        }
        throw Bad();
    }
    std::string number() { bool minus; const std::string s = digits(minus); return minus ? "-" + s : s; }

    void remember(const std::string& s) { if (t_.names.size() < 10) t_.names.push_back(s); }

    std::string word() {
        const char* const from = p_;
        while (p_ != end_ && *p_ != '@') ++p_;
        const std::string s(from, p_);
        need('@');
        if (s.empty()) throw Bad();
        return s;
    }

    std::string piece() {
        const Deeper d(*this);
        const char c = peek();
        if (c >= '0' && c <= '9') {
            ++p_;
            if ((size_t)(c - '0') >= t_.names.size()) throw Bad();
            return t_.names[(size_t)(c - '0')];
        }
        if (c != '?') { const std::string s = word(); remember(s); return s; }
        ++p_;
        if (peek() == '$') { --p_; const std::string s = templated(nullptr); remember(s); return s; }
        if (take('A')) { remember("A" + word()); return "`anonymous namespace'"; }
        if (peek() == '?') {
            const bool was = std::exchange(inner_, true);
            std::string s = symbol();
            inner_ = was;
            return "`" + s + "'";
        }
        if (take('Q')) { return "[" + className() + "]"; }
        return "`" + number() + "'";
    }

    std::string scopes(const std::string& first) {
        std::string s = first;
        while (!take('@')) s = piece() + "::" + s;
        return s;
    }

    std::string className() { const std::string first = piece(); return scopes(first); }

    std::string templated(Name* n) {
        const Deeper d(*this);
        if (!take("?$")) throw Bad();
        Tables outer;
        std::swap(outer, t_);
        std::string s;
        if (n && peek() == '?') { ++p_; special(*n); }
        else { s = word(); remember(s); }
        std::string args;
        bool any = false;
        while (!take('@')) {
            if (take("$$V") || take("$$Z") || take("$$$V") || take("$S")) continue;
            args += (any ? "," : "") + argument();
            any = true;
        }
        std::swap(outer, t_);
        if (n) { if (n->head.empty() && n->kind == Name::Usual) n->head = s; n->args = "<" + closed(args); return {}; }
        return s + "<" + closed(args);
    }

    std::string pointee() {
        const bool was = std::exchange(inner_, true);
        const std::string s = symbol();
        inner_ = was;
        return s;
    }

    std::string argument() {
        const Deeper d(*this);
        if (peek() != '$' || peek(1) == '$') return type(true).text();
        ++p_;
        const char c = next();
        switch (c) {
            case '0': return number();
            case '1': return take('@') ? "NULL" : "&" + pointee();
            case 'E': return pointee();
            case 'D': return "`template-parameter" + number() + "'";
            case 'F': { const std::string a = number(); return "{" + a + "," + number() + "}"; }
            case 'G': { const std::string a = number(), b = number(); return "{" + a + "," + b + "," + number() + "}"; }
            case 'H': { const std::string a = pointee(); return "{" + a + "," + number() + "}"; }
            case 'I': { const std::string a = pointee(), b = number(); return "{" + a + "," + b + "," + number() + "}"; }
            case 'J': { const std::string a = pointee(), b = number(), e = number(); return "{" + a + "," + b + "," + e + "," + number() + "}"; }
            case 'M': type(false); return argument0();
            case 'Q': return "`non-type-template-parameter" + number() + "'";
            default: throw Bad();
        }
    }
    std::string argument0() {
        --p_;
        if (*p_ != '$') { ++p_; const char c = next(); --p_; if (c == '0' || c == '1' || c == 'E' || (c >= 'F' && c <= 'J')) { const std::string keep(p_, end_); Reader r("$" + keep, how_); r.t_ = t_; r.inner_ = inner_; const std::string s = r.argument(); p_ = end_ - (r.end_ - r.p_); t_ = r.t_; return s; } }
        throw Bad();
    }

    static const char* cvOf(char c) { return c == 'B' ? "const" : c == 'C' ? "volatile" : c == 'D' ? "const volatile" : ""; }

    Type function(const std::string& owner, bool member) {
        const Deeper d(*this);
        std::string after;
        if (member) after = own();
        next();
        Type r;
        if (!take('@')) r = returned();
        const std::string args = parameters();
        throws(after);
        return {r.left, "(" + args + ")" + after + r.right, r.call};
    }

    std::string own() {
        std::string ref;
        for (;; ++p_) {
            const char c = peek();
            if (c == 'G') ref = "&";
            else if (c == 'H') ref = "&&";
            else if (c != 'E' && c != 'F' && c != 'I') break;
        }
        take("$A");
        const char c = next();
        if (c < 'A' || c > 'D') throw Bad();
        if (!how_.returns && !how_.nameOnly) return {};
        return std::string(cvOf(c)) + (*cvOf(c) ? " " : "") + ref;
    }

    void throws(std::string& after) {
        if (take("_E")) { after += " noexcept"; return; }
        if (!take('Z')) throw Bad();
    }

    Type returned() {
        std::string cv;
        if (take('?')) { const char c = next(); if (c < 'A' || c > 'D') throw Bad(); cv = cvOf(c); }
        Type t = take("?<") ? Type{"<" + className()} : type(false);
        t.left = qualified(t.left, cv);
        return t;
    }

    std::string parameters() {
        if (take('X')) return "void";
        std::string s;
        for (bool any = false;; any = true) {
            if (take('@')) return s;
            if (take('Z')) return s + (any ? ",..." : "...");
            const char c = peek();
            Type t;
            if (c >= '0' && c <= '9') {
                ++p_;
                if ((size_t)(c - '0') >= t_.types.size()) throw Bad();
                t = t_.types[(size_t)(c - '0')];
            } else {
                const char* const from = p_;
                t = type(false);
                if (p_ - from > 1 && t_.types.size() < 10) t_.types.push_back(t);
            }
            s += (any ? "," : "") + t.text();
        }
    }

    Type array(Type (Reader::*of)()) {
        std::string dims;
        bool minus;
        const int n = std::atoi(digits(minus).c_str());
        if (minus || n < 1 || n > 64) throw Bad();
        for (int i = 0; i < n; ++i) dims += "[" + number() + "]";
        Type t = (this->*of)();
        return {t.left, dims + t.right};
    }
    Type element() {
        std::string cv;
        if (take("$$C")) cv = cvOf(next());
        Type t = type(false);
        t.left = qualified(t.left, cv);
        return t;
    }

    Type pointer(const std::string& sign, const std::string& own) {
        while (peek() == 'E' || peek() == 'F' || peek() == 'I') ++p_;
        std::string mark = !take("$A") ? sign : sign == "*" ? "^" : "%";
        const char c = next();
        if (c == '6' || c == '7') {
            const Type f = function({}, false);
            return {f.left + (f.call ? "(" : " (") + mark + own, ")" + f.right, true};
        }
        if (c == '8' || c == '9') {
            const std::string owner = className();
            const Type f = function(owner, true);
            return {f.left + " ( " + owner + "::" + mark + own, ")" + f.right, true};
        }
        std::string cv, owner;
        if (c >= 'A' && c <= 'D') cv = cvOf(c);
        else if (c >= 'Q' && c <= 'T') { cv = cvOf((char)(c - 'Q' + 'A')); owner = className() + "::"; }
        else throw Bad();
        if (take('Y')) {
            Type t = array(&Reader::element);
            return {joined(t.left, cv) + " (" + owner + mark + (own.empty() ? "" : " " + own), ")" + t.right};
        }
        const Type t = type(false);
        if (!own.empty()) mark += " " + own;
        return {glued(t.call, qualified(t.left, cv), owner + mark), t.right, t.call};
    }

    Type type(bool argument) {
        const Deeper d(*this);
        const char c = next();
        if (c >= 'C' && c <= 'O' && kPlain[c - 'C']) return {kPlain[c - 'C'], {}};
        switch (c) {
            case 'X': return {"void", {}};
            case 'Z': return {"...", {}};
            case 'T': return {(how_.tags ? "union " : "") + className(), {}};
            case 'U': return {(how_.tags ? "struct " : "") + className(), {}};
            case 'V': return {(how_.tags ? "class " : "") + className(), {}};
            case 'W': { const char k = next(); if (k < '0' || k > '7') throw Bad(); return {(how_.tags ? "enum " : "") + className(), {}}; }
            case 'Y': return {(how_.tags ? "cointerface " : "") + className(), {}};
            case 'P': return pointer("*", "");
            case 'Q': return pointer("*", "const");
            case 'R': return pointer("*", "volatile");
            case 'S': return pointer("*", "const volatile");
            case 'A': return pointer("&", "");
            case 'B': return pointer("&", "volatile");
            case '?': {
                if (argument) return {"`template-parameter-" + number() + "'", {}};
                const char k = next();
                if (k < 'A' || k > 'D') throw Bad();
                Type t = type(false);
                t.left = joined(t.left, cvOf(k));
                return t;
            }
            case '_': return {extended(), {}};
            case '$': break;
            default: throw Bad();
        }
        need('$');
        switch (next()) {
            case 'Q': return pointer("&&", "");
            case 'R': return pointer("&&", "volatile");
            case 'T': return {"std::nullptr_t", {}};
            case 'Y': return {className(), {}};
            case 'C': { const char k = next(); if (k < 'A' || k > 'D') throw Bad(); Type t = type(false); if (k != 'A') t.left = joined(t.left, cvOf(k)) + " "; return t; }
            case 'B': { if (!take('Y')) return type(false); Type t = array(&Reader::element); t.left += " "; return t; }
            case 'A': {
                const char k = next();
                if (k == '6') { Type t = function({}, false); t.left += " "; return t; }
                if (k == '8') { need('@'); need('@'); Type t = function({}, true); t.left += " "; return t; }
                throw Bad();
            }
            default: throw Bad();
        }
    }

    std::string extended() {
        switch (next()) {
            case 'D': return "__int8";
            case 'E': return "unsigned __int8";
            case 'F': return "__int16";
            case 'G': return "unsigned __int16";
            case 'H': return "__int32";
            case 'I': return "unsigned __int32";
            case 'J': return "__int64";
            case 'K': return "unsigned __int64";
            case 'L': return "__int128";
            case 'M': return "unsigned __int128";
            case 'N': return "bool";
            case 'P': return "auto";
            case 'Q': return "char8_t";
            case 'S': return "char16_t";
            case 'T': return "decltype(auto)";
            case 'U': return "char32_t";
            case 'W': return "wchar_t";
            default: throw Bad();
        }
    }

    void special(Name& n) {
        const char c = next();
        if (c == '0' || c == '1') { n.kind = Name::Structor; n.head = c == '1' ? "~" : ""; return; }
        if (c >= '2' && c <= '9') { n.head = kOperators[c - '2']; return; }
        if (c == 'B') { n.kind = Name::Conversion; n.head = "operator"; return; }
        if (c >= 'A' && c <= 'Z') { n.head = kLetters[c - 'A']; return; }
        if (c != '_') throw Bad();
        const char k = next();
        if (k >= '0' && k <= '9') { n.head = kMoreDigits[k - '0']; if (k == '7' || k == '8') n.kind = Name::Table; return; }
        if (k == 'C') { n.kind = Name::String; return; }
        if (k == 'S') n.kind = Name::Table;
        if (k == 'R') {
            const char r = next();
            if (r == '0') { const Type t = returned(); n.head = t.text() + " `RTTI Type Descriptor'"; n.kind = Name::Typeless; }
            else if (r == '1') {
                std::string s = "`RTTI Base Class Descriptor at (";
                for (int i = 0; i < 4; ++i) s += (i ? "," : "") + number();
                n.head = s + ")'";
                n.kind = Name::Typeless;
            } else if (r == '2') { n.head = "`RTTI Base Class Array'"; n.kind = Name::Typeless; }
            else if (r == '3') { n.head = "`RTTI Class Hierarchy Descriptor'"; n.kind = Name::Typeless; }
            else if (r == '4') { n.head = "`RTTI Complete Object Locator'"; n.kind = Name::Table; }
            else throw Bad();
            return;
        }
        if (k >= 'A' && k <= 'Z' && kMoreLetters[k - 'A']) { n.head = kMoreLetters[k - 'A']; return; }
        if (k != '_') throw Bad();
        const char m = next();
        if (m < 'A' || m > 'M') throw Bad();
        n.head = kLastLetters[m - 'A'];
        if (m == 'K') n.head += word();
        if (m == 'E' || m == 'F') {
            const bool whole = peek() == '?';
            n.head += (whole ? pointee() : piece()) + "''";
            if (whole) need('@');
        }
    }

    Name name() {
        Name n;
        if (peek() == '?' && peek(1) == '$') templated(&n);
        else if (take('?')) special(n);
        else n.head = piece();
        if (n.kind == Name::String) return n;
        if (n.kind == Name::Structor) {
            const std::string owner = piece();
            n.head += owner;
            n.text = scopes(owner + "::" + n.head + n.args);
            return n;
        }
        n.text = scopes(n.head + (n.kind == Name::Conversion ? "" : n.args));
        return n;
    }

    std::string typed(Name& n) {
        if (n.kind == Name::Typeless && p_ == end_) return n.text;
        const bool external = take("$$J");
        if (external) for (int n = next() - '0'; n > 0; --n) next();
        if (!external && !take("$$F") && !take("$$H")) take("$$Q");
        const char c = next();
        if (c == '5') return n.text + "{" + number() + "}'";
        if (c >= '0' && c <= '4') {
            const bool far = peek() >= 'P' && peek() <= 'S';
            if (far) ++p_;
            Type t = far ? pointer("*", "") : type(false);
            std::string cv;
            if (p_ != end_) { while (peek() == 'E' || peek() == 'F' || peek() == 'I') ++p_; const char k = next(); if (k >= 'A' && k <= 'D') cv = cvOf(k); }
            t.left = qualified(t.left, cv);
            return joined(t.left, n.text) + t.right;
        }
        if (c == '6' || c == '7') {
            while (peek() == 'E' || peek() == 'F' || peek() == 'I') ++p_;
            std::string cv = cvOf(next()), of;
            while (!take('@')) of += (of.empty() ? "`" : "'s `") + className();
            return joined(cv, n.text) + (of.empty() ? "" : "{for " + of + "'}");
        }
        if (c == '8' || c == '9') return n.text;
        if (c != '$' && (c < 'A' || c > 'Z')) throw Bad();
        const int k = c - 'A';
        const bool special = c == '$', thunk = special || (k < 24 && (k & 7) >= 6), member = special || (k < 24 && (k & 7) != 2 && (k & 7) != 3);
        if (special) {
            const bool more = take('R');
            const char x = next();
            if (!more && x == 'B') {
                n.text += "{" + number() + ",{flat}}' ";
                return "[thunk]: " + n.text;
            }
            if (x < '0' || x > '5') throw Bad();
            n.text += more ? "`vtordispex{" : "`vtordisp{";
            for (int i = 0; i < (more ? 4 : 2); ++i) n.text += (i ? "," : "") + number();
            n.text += "}' ";
        } else         if (thunk) n.text += "`adjustor{" + number() + "}' ";
        std::string after;
        if (member) after += own();
        next();
        Type r;
        const bool none = take('@');
        if (!none) r = returned();
        const std::string args = parameters();
        throws(after);
        std::string s = n.text;
        if (n.kind == Name::Conversion) { s += " " + r.text() + n.args; n.text = s; }
        s += "(" + args + ")" + after;
        if (how_.returns && !none && n.kind != Name::Conversion) s = glued(r.call, r.left, s) + r.right;
        return std::string(external ? "extern \"C\" " : "") + (thunk ? "[thunk]:" : "") + s;
    }

    const char*       p_;
    const char*       end_;
    Undecorated       how_;
    Tables            t_;
    int               depth_ = 0;
    bool              inner_ = false;
};

}

std::string undecorate(const std::string& symbol, const Undecorated& how) {
    try {
        return Reader(symbol, how).symbol();
    } catch (const Bad&) {
        return {};
    }
}

}
