#pragma once
#include "core/Types.h"
#include "core/Words.h"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace velocity_dism {

struct Link {
    int from = 0, to = 0;
    u64 rva = 0;
};

inline std::string markName(u64 rva, const std::string& name) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "\x01%llX\x02", (unsigned long long)rva);
    return buf + name + "\x03";
}

inline constexpr char kNoteMark = '\x05';

inline std::string unmarked(const std::string& s, std::vector<Link>* links = nullptr, int* note = nullptr) {
    if (links) links->clear();
    if (s.find('\x01') == std::string::npos && s.find(kNoteMark) == std::string::npos) return s;
    std::string out;
    out.reserve(s.size());
    Link l;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\x01') {
            const size_t e = s.find('\x02', i);
            if (e == std::string::npos) break;
            l.rva = std::strtoull(s.c_str() + i + 1, nullptr, 16);
            l.from = (int)out.size();
            i = e;
        } else if (s[i] == '\x03') {
            l.to = (int)out.size();
            if (links) links->push_back(l);
        } else if (s[i] == kNoteMark) {
            if (note) *note = (int)out.size();
        } else out += s[i];
    }
    return out;
}

inline bool isMarked(const std::string& name) { return !name.empty() && name[0] == '\x01'; }
inline u64  markedAt(const std::string& name) { return std::strtoull(name.c_str() + 1, nullptr, 16); }
inline bool isQuoted(const std::string& name) {
    const size_t at = isMarked(name) ? name.find('\x02') + 1 : 0;
    return name.compare(at, 1, "\"") == 0 || name.compare(at, 2, "L\"") == 0;
}

struct Line {
    std::string       s;
    std::vector<Link> links;
    int               note = -1;

    Line() = default;
    Line(const std::string& marked) { s = unmarked(marked, &links, &note); }

    const Link* linkAt(int column) const {
        for (const Link& l : links) if (column >= l.from && column < l.to) return &l;
        return nullptr;
    }
    std::string wordAt(int column, int* from = nullptr, int* to = nullptr) const {
        if (from) *from = column;
        if (to) *to = column;
        if (column < 0 || column >= (int)s.size()) return {};
        int a = column, b = column;
        const Link* l = linkAt(column);
        if (l) { a = l->from; b = l->to; }
        else {
            while (b < (int)s.size() && isWordAt(s, b) && !linkAt(b)) ++b;
            if (b == column) return {};
            while (a > 0 && isWordAt(s, a - 1) && !linkAt(a - 1)) --a;
        }
        if (from) *from = a;
        if (to) *to = b;
        const std::string w = s.substr(a, b - a);
        return l ? markName(l->rva, w) : w;
    }
};

}
