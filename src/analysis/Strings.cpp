#include "analysis/Strings.h"
#include "pe/PEFormat.h"

#include <algorithm>

namespace velocity_dism::analysis {

static bool isText(u8 c) { return (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t'; }

std::vector<StringRef> findStrings(const Program& prog, ThreadPool& pool) {
    const Image& img = *prog.image();
    const u8* mem = img.imageData();

    struct Part { RVA from, to, end; bool code; };
    std::vector<Part> parts;
    auto add = [&](RVA from, RVA end, bool code) {
        for (RVA r = from; r < end; r += 1 << 20) parts.push_back({r, std::min<RVA>(end, r + (1 << 20)), end, code});
    };
    const int tables[] = {pe::DIR_EXCEPTION, pe::DIR_BASERELOC};
    RVA first = img.imageSize();
    for (const auto& s : img.sections()) {
        first = std::min<RVA>(first, s.rva);
        bool skip = false;
        for (int t : tables) {
            const RVA at = img.directory(t).VirtualAddress;
            skip |= at == s.rva && at != 0;
        }
        const RVA size = s.virtualSize ? std::min(s.virtualSize, s.rawSize) : s.rawSize;
        if (!skip) add(s.rva, std::min<RVA>(s.rva + size, img.imageSize()), img.isCodeSection(img.rvaToVA(s.rva)));
    }
    add(0, first, false);

    std::vector<std::vector<StringRef>> found(parts.size());
    pool.parallelFor(0, parts.size(), [&](size_t i) {
        const Part& p = parts[i];
        const size_t minLen = p.code ? 16 : 5;
        const auto startsWide = [&](RVA r) {
            const bool behind = r >= 2 && !mem[r - 1] && isText(mem[r - 2]);
            if (!behind && (!r || !isText(mem[r - 1]))) return true;
            const RVA last = behind ? r - 2 : r;
            size_t run = 1;
            while (run < minLen && run <= last && isText(mem[last - run])) ++run;
            const bool own = run > 1 && run < minLen && !(last & 3);
            return behind ? run > 1 && !own : own;
        };
        for (RVA r = p.from; r < p.to; ++r) {
            if (!isText(mem[r])) continue;
            const bool wide = r + 1 < p.end && mem[r + 1] == 0;
            if (!wide) {
                if (r > p.from && isText(mem[r - 1])) continue;
                if (r == p.from && r && isText(mem[r - 1]) && prog.image()->sectionForVA(img.rvaToVA(r - 1)) ==
                                                              prog.image()->sectionForVA(img.rvaToVA(r))) {
                    while (r < p.to && isText(mem[r])) ++r;
                    if (r < p.to && !mem[r]) r -= 2;
                    continue;
                }
                RVA e = r;
                while (e < p.end && isText(mem[e])) ++e;
                if (e < p.end && mem[e] == 0 && e - r >= minLen && !prog.isCodeByte(img.rvaToVA(r)))
                    found[i].push_back({(u32)r, (u32)(e - r), false});
                r = e < p.end && !mem[e] ? e - 2 : e;
            } else {
                if (!startsWide(r)) continue;
                size_t n = 1;
                while (r + 2 * n + 1 < p.end && isText(mem[r + 2 * n]) && mem[r + 2 * n + 1] == 0) ++n;
                const bool ended = r + 2 * n + 1 < p.end && mem[r + 2 * n] == 0 && mem[r + 2 * n + 1] == 0;
                if (ended && n >= minLen && !prog.isCodeByte(img.rvaToVA(r)))
                    found[i].push_back({(u32)r, (u32)n, true});
            }
        }
    });
    std::vector<StringRef> out;
    size_t total = 0;
    for (const auto& f : found) total += f.size();
    out.reserve(total);
    for (const auto& f : found) out.insert(out.end(), f.begin(), f.end());
    const auto before = [](const StringRef& a, const StringRef& b) { return a.rva < b.rva; };
    std::sort(out.begin(), out.end(), before);
    std::vector<StringRef> made;
    for (const auto& [rva, s] : prog.madeStrings()) {
        const StringRef r{(u32)rva, (u32)prog.stringAt(img.rvaToVA(rva))->text.size(), s.wide};
        if (!std::binary_search(out.begin(), out.end(), r, before)) made.push_back(r);
    }
    if (!made.empty()) {
        const size_t old = out.size();
        out.insert(out.end(), made.begin(), made.end());
        std::inplace_merge(out.begin(), out.begin() + (ptrdiff_t)old, out.end(), before);
    }
    return out;
}

std::string stringText(const Image& img, const StringRef& s, size_t maxLen) {
    const u8* p = img.imageData() + s.rva;
    const size_t n = std::min<size_t>(s.len, maxLen), step = s.wide ? 2 : 1;
    std::string t(n, ' ');
    for (size_t i = 0; i < n; ++i) t[i] = static_cast<char>(p[i * step]);
    return t;
}

static u8 lower(u8 c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

static std::string insideQuotes(const std::string& s) {
    const size_t from = s.compare(0, 2, "L\"") == 0 ? 2 : 1;
    if (s.size() <= from || s[from - 1] != '"') return {};
    size_t to = from;
    while (to < s.size() && s[to] != '"') to += s[to] == '\\' ? 2 : 1;
    return to < s.size() && (to + 1 == s.size() || s.compare(to + 1, std::string::npos, ",0") == 0) ? s.substr(from, to - from) : std::string();
}

std::vector<u32> filterStrings(const Image& img, const std::vector<StringRef>& all, const std::string& needle) {
    const auto holding = [&](std::vector<std::string> wants) {
        for (std::string& want : wants) for (char& c : want) c = static_cast<char>(lower(static_cast<u8>(c)));
        std::vector<u32> out;
        for (size_t i = 0; i < all.size(); ++i) {
            const StringRef& s = all[i];
            const u8* p = img.imageData() + s.rva;
            const size_t step = s.wide ? 2 : 1;
            const bool hit = std::any_of(wants.begin(), wants.end(), [&](const std::string& want) {
                for (size_t a = 0; a + want.size() <= s.len; ++a) {
                    size_t k = 0;
                    while (k < want.size() && lower(p[(a + k) * step]) == static_cast<u8>(want[k])) ++k;
                    if (k == want.size()) return true;
                }
                return false;
            });
            if (hit) out.push_back(static_cast<u32>(i));
        }
        return out;
    };
    std::vector<std::string> wants{needle};
    if (std::string plain = unescapeC(needle); plain != needle) wants.push_back(std::move(plain));
    std::vector<u32> out = holding(std::move(wants));
    std::string inside = out.empty() ? insideQuotes(needle) : std::string();
    if (!inside.empty()) out = holding({unescapeC(inside)});
    if (out.empty() && inside.size() > 3 && inside.compare(inside.size() - 3, 3, "...") == 0) out = holding({unescapeC(inside.substr(0, inside.size() - 3))});
    return out;
}

}
