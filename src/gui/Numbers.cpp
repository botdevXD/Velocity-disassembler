#include "gui/Numbers.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>

namespace velocity_dism::gui {

static bool digit(char c) { return c >= '0' && c <= '9'; }
static bool word(char c) { return std::isalnum((unsigned char)c) || c == '_' || c == '?' || c == '@' || c == '$'; }

static bool parse(const std::string& w, Literal& out) {
    size_t i = 0;
    out.hex = w.size() > 2 && w[0] == '0' && (w[1] == 'x' || w[1] == 'X');
    if (out.hex) i = 2;
    const size_t first = i;
    while (i < w.size() && (out.hex ? std::isxdigit((unsigned char)w[i]) != 0 : digit(w[i]))) ++i;
    if (i == first || i - first > (out.hex ? 16u : 20u)) return false;
    out.suffix = w.substr(i);
    for (char c : out.suffix) if (c != 'u' && c != 'U' && c != 'l' && c != 'L') return false;
    out.value = std::strtoull(w.substr(first, i - first).c_str(), nullptr, out.hex ? 16 : 10);
    return true;
}

static size_t nameEnd(const std::string& s, size_t i) {
    if (s[i] != '`' && !(s[i] == '<' && i && word(s[i - 1]))) return i;
    std::string open;
    for (size_t k = i; k < s.size(); ++k) {
        const char c = s[k];
        if (c == '`' || c == '<') open += c;
        else if (c == '\'' && !open.empty()) {
            while (!open.empty() && open.back() != '`') open.pop_back();
            if (open.empty()) return i;
            open.pop_back();
        } else if (c == '>' && !open.empty() && open.back() == '<' && s[k - 1] != '-') open.pop_back();
        else if (c == ';' || c == '"' || c == '\x01') return i;
        if (open.empty()) return k + 1;
    }
    return i;
}

std::vector<Literal> literals(const std::string& s, bool asmLine) {
    std::vector<Literal> out;
    size_t i = 0, hidden = 0;
    if (asmLine && !s.empty() && s[0] != ';') {
        const size_t colon = s.find(':');
        const size_t sp = colon == std::string::npos ? colon : s.find(' ', colon);
        if (sp != std::string::npos) i = sp;
    }
    while (i < s.size()) {
        const char c = s[i];
        if (c == '\x01') {
            const size_t name = s.find('\x02', i), end = s.find('\x03', i);
            if (name == std::string::npos || end == std::string::npos) break;
            hidden += name - i + 2;
            i = end + 1;
            continue;
        }
        if (asmLine ? c == ';' : c == '/' && i + 1 < s.size() && s[i + 1] == '/') break;
        if (const size_t e = nameEnd(s, i); e != i) { i = e; continue; }
        if (c == '"' || c == '\'') {
            size_t e = i + 1;
            while (e < s.size() && s[e] != c) e += s[e] == '\\' ? 2 : 1;
            i = e + 1;
            continue;
        }
        if (c == '#') { while (++i < s.size() && word(s[i])) {} continue; }
        if (!word(c)) { ++i; continue; }
        size_t e = i;
        while (e < s.size() && word(s[e])) ++e;
        if (digit(c) && e < s.size() && s[e] == '.') {
            ++e;
            while (e < s.size() && (word(s[e]) || ((s[e] == '-' || s[e] == '+') && (s[e - 1] == 'e' || s[e - 1] == 'E')))) ++e;
        } else if (Literal lit; digit(c) && parse(s.substr(i, e - i), lit)) {
            lit.from = (int)i;
            lit.to = (int)e;
            lit.column = (int)(i - hidden);
            out.push_back(std::move(lit));
        }
        i = e;
    }
    return out;
}

std::string withBases(std::string line, i64 row, const NumberBases& bases, bool asmLine) {
    const auto it = bases.find(row);
    if (it == bases.end()) return line;
    const std::vector<Literal> all = literals(line, asmLine);
    for (auto e = it->second.rbegin(); e != it->second.rend(); ++e) {
        if (e->first < 0 || e->first >= (int)all.size()) continue;
        const Literal& l = all[e->first];
        if (l.hex == e->second.hex) continue;
        char buf[32];
        std::snprintf(buf, sizeof buf, e->second.hex ? "0x%llX" : "%llu", (unsigned long long)l.value);
        line.replace(l.from, l.to - l.from, buf + l.suffix);
    }
    return line;
}

}
