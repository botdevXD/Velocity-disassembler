#include "core/Json.h"
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace velocity_dism {

std::optional<bool> Json::flag() const {
    if (const bool* b = std::get_if<bool>(&v_)) return *b;
    if (const i64* n = std::get_if<i64>(&v_)) return *n != 0;
    if (const std::string* s = text()) {
        if (*s == "true" || *s == "1") return true;
        if (*s == "false" || *s == "0" || s->empty()) return false;
    }
    return std::nullopt;
}

std::optional<i64> Json::number() const {
    if (const i64* n = std::get_if<i64>(&v_)) return *n;
    if (const u64* n = std::get_if<u64>(&v_)) return (i64)*n;
    if (const double* d = std::get_if<double>(&v_)) return *d == std::floor(*d) && std::fabs(*d) < 9e18 ? std::optional<i64>((i64)*d) : std::nullopt;
    if (const std::string* s = text(); s && !s->empty()) {
        char* end = nullptr;
        const i64 n = std::strtoll(s->c_str(), &end, s->compare(0, 2, "0x") == 0 ? 16 : 10);
        if (!*end) return n;
    }
    return std::nullopt;
}

const Json* Json::get(const std::string& key) const {
    if (const Object* o = members())
        for (const auto& [k, v] : *o) if (k == key) return v.isNull() ? nullptr : &v;
    return nullptr;
}

Json& Json::set(std::string key, Json value) {
    if (isNull()) v_ = Object{};
    std::get<Object>(v_).emplace_back(std::move(key), std::move(value));
    return *this;
}

Json& Json::add(Json value) {
    if (isNull()) v_ = List{};
    std::get<List>(v_).push_back(std::move(value));
    return *this;
}

static bool follows(const std::string& s, size_t i) { return i < s.size() && ((u8)s[i] & 0xC0) == 0x80; }

static size_t character(const std::string& s, size_t i) {
    const u8 c = (u8)s[i], d = i + 1 < s.size() ? (u8)s[i + 1] : 0;
    if (c < 0x80) return 1;
    if (c >= 0xC2 && c < 0xE0) return follows(s, i + 1) ? 2 : 0;
    if (c >= 0xE0 && c < 0xF0) return follows(s, i + 1) && follows(s, i + 2) && !(c == 0xE0 && d < 0xA0) && !(c == 0xED && d >= 0xA0) ? 3 : 0;
    if (c >= 0xF0 && c < 0xF5) return follows(s, i + 1) && follows(s, i + 2) && follows(s, i + 3) && !(c == 0xF0 && d < 0x90) && !(c == 0xF4 && d >= 0x90) ? 4 : 0;
    return 0;
}

static void quote(std::string& out, const std::string& s) {
    out += '"';
    for (size_t i = 0; i < s.size();) {
        const u8 c = (u8)s[i];
        const size_t n = character(s, i);
        if (n > 1) { out.append(s, i, n); i += n; continue; }
        ++i;
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c >= 0x20 && c < 0x7F) { out += (char)c; break; }
                char b[8];
                std::snprintf(b, sizeof b, "\\u%04x", c);
                out += b;
        }
    }
    out += '"';
}

void Json::write(std::string& out) const {
    struct Writer {
        std::string& out;
        void operator()(std::monostate) const { out += "null"; }
        void operator()(bool b) const { out += b ? "true" : "false"; }
        void operator()(i64 n) const { out += std::to_string(n); }
        void operator()(u64 n) const { out += std::to_string(n); }
        void operator()(double d) const {
            if (!std::isfinite(d)) { out += "null"; return; }
            char b[40];
            out.append(b, std::to_chars(b, b + sizeof b, d).ptr);
        }
        void operator()(const std::string& s) const { quote(out, s); }
        void operator()(const List& l) const {
            out += '[';
            for (size_t i = 0; i < l.size(); ++i) { if (i) out += ','; l[i].write(out); }
            out += ']';
        }
        void operator()(const Object& o) const {
            out += '{';
            for (size_t i = 0; i < o.size(); ++i) { if (i) out += ','; quote(out, o[i].first); out += ':'; o[i].second.write(out); }
            out += '}';
        }
    };
    std::visit(Writer{out}, v_);
}

std::string Json::dump() const {
    std::string s;
    write(s);
    return s;
}

namespace {
struct Reader {
    const std::string& s;
    size_t i = 0;
    std::string err;

    bool fail(const char* what) { if (err.empty()) err = std::string(what) + " at " + std::to_string(i); return false; }
    void space() { while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) ++i; }
    bool eat(char c) { space(); if (i >= s.size() || s[i] != c) return false; ++i; return true; }
    bool word(const char* w) { const size_t n = std::strlen(w); if (s.compare(i, n, w) != 0) return false; i += n; return true; }

    bool four(u32& v) {
        if (i + 4 > s.size()) return fail("cut off escape");
        const auto r = std::from_chars(s.data() + i, s.data() + i + 4, v, 16);
        if (r.ptr != s.data() + i + 4) return fail("bad escape");
        i += 4;
        return true;
    }
    static void encode(std::string& out, u32 c) {
        if (c < 0x80) out += (char)c;
        else if (c < 0x800) { out += (char)(0xC0 | c >> 6); out += (char)(0x80 | (c & 63)); }
        else if (c < 0x10000) { out += (char)(0xE0 | c >> 12); out += (char)(0x80 | (c >> 6 & 63)); out += (char)(0x80 | (c & 63)); }
        else { out += (char)(0xF0 | c >> 18); out += (char)(0x80 | (c >> 12 & 63)); out += (char)(0x80 | (c >> 6 & 63)); out += (char)(0x80 | (c & 63)); }
    }
    bool string(std::string& out) {
        for (;;) {
            if (i >= s.size()) return fail("text without an end");
            const char c = s[i++];
            if (c == '"') return true;
            if ((u8)c < 0x20) return fail("control character in a text");
            if (c != '\\') { out += c; continue; }
            if (i >= s.size()) return fail("cut off escape");
            switch (s[i++]) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    u32 a = 0, b = 0;
                    if (!four(a)) return false;
                    if (a >= 0xD800 && a < 0xDC00) {
                        const size_t back = i;
                        if (word("\\u")) { if (!four(b)) return false; }
                        if (b >= 0xDC00 && b < 0xE000) a = 0x10000 + ((a - 0xD800) << 10) + (b - 0xDC00);
                        else { i = back; a = 0xFFFD; }
                    } else if (a >= 0xDC00 && a < 0xE000) a = 0xFFFD;
                    encode(out, a);
                    break;
                }
                default: --i; return fail("bad escape");
            }
        }
    }
    bool value(Json& out, int depth) {
        if (depth > 64) return fail("nested too deep");
        space();
        if (i >= s.size()) return fail("cut off");
        const char c = s[i];
        if (c == '"') { ++i; std::string t; if (!string(t)) return false; out = std::move(t); return true; }
        if (c == '{') {
            ++i;
            Json::Object o;
            if (!eat('}')) do {
                std::string key;
                if (!eat('"')) return fail("a name is missing");
                if (!string(key)) return false;
                if (!eat(':')) return fail("':' is missing");
                Json v;
                if (!value(v, depth + 1)) return false;
                o.emplace_back(std::move(key), std::move(v));
                if (eat('}')) { out = std::move(o); return true; }
            } while (eat(','));
            else { out = std::move(o); return true; }
            return fail("'}' is missing");
        }
        if (c == '[') {
            ++i;
            Json::List l;
            if (eat(']')) { out = std::move(l); return true; }
            do {
                Json v;
                if (!value(v, depth + 1)) return false;
                l.push_back(std::move(v));
                if (eat(']')) { out = std::move(l); return true; }
            } while (eat(','));
            return fail("']' is missing");
        }
        if (word("true")) { out = true; return true; }
        if (word("false")) { out = false; return true; }
        if (word("null")) { out = nullptr; return true; }
        const size_t from = i;
        bool whole = true;
        for (; i < s.size() && (std::strchr("+-.eE", s[i]) ? s[i] != 0 : s[i] >= '0' && s[i] <= '9'); ++i) whole &= s[i] != '.' && s[i] != 'e' && s[i] != 'E';
        const char *a = s.data() + from, *b = s.data() + i;
        if (whole) {
            i64 n = 0;
            if (const auto r = std::from_chars(a, b, n); r.ec == std::errc() && r.ptr == b && a != b) { out = n; return true; }
            u64 u = 0;
            if (const auto r = std::from_chars(a, b, u); r.ec == std::errc() && r.ptr == b && a != b) { out = u; return true; }
        }
        double d = 0;
        if (const auto r = std::from_chars(a, b, d); r.ec == std::errc() && r.ptr == b && a != b) { out = d; return true; }
        i = from;
        return fail("unexpected character");
    }
};
}

std::optional<Json> Json::parse(const std::string& text, std::string& err) {
    Reader r{text};
    Json v;
    if (r.value(v, 0)) {
        r.space();
        if (r.i == text.size()) return v;
        r.fail("something follows");
    }
    err = r.err;
    return std::nullopt;
}

}
