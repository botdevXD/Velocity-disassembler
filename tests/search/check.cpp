#include "analysis/Analyzer.h"
#include "analysis/Search.h"
#include "analysis/Strings.h"
#include "core/Words.h"
#include "gui/Numbers.h"
#include <cstdio>
#include <cstring>
#include <random>
#include <set>

using namespace velocity_dism;
using namespace velocity_dism::analysis;
using Kind = Query::Kind;
using Hit  = Search::Hit;

static std::mt19937_64 g_rng(1);
static i64 roll(i64 a, i64 b) { return a + (i64)(g_rng() % (u64)(b - a + 1)); }
static size_t g_checks = 0, g_bad = 0;

static void check(bool ok, const std::string& what) {
    ++g_checks;
    if (!ok && ++g_bad <= 12) std::printf("  FAILED: %s\n", what.c_str());
}

static std::string lower(std::string s) { for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; }
static std::string hex(u64 v) { char b[32]; std::snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }

template <class Key>
static std::optional<Hit> naiveNext(const std::vector<Hit>& all, i64 at, bool up, bool wraps, bool& wrapped, Key key) {
    wrapped = false;
    const Hit* best = nullptr;
    for (const Hit& h : all) if (up ? key(h) < at && (!best || key(h) > key(*best)) : key(h) > at && (!best || key(h) < key(*best))) best = &h;
    if (best) return *best;
    if (!wraps || all.empty()) return std::nullopt;
    wrapped = true;
    return up ? all.back() : all.front();
}

int main(int argc, char** argv) {
    if (argc < 2) { std::printf("usage: search_check file.dll [seed] [rounds]\n"); return 2; }
    const int rounds = argc > 3 ? std::atoi(argv[3]) : 40;
    g_rng.seed(argc > 2 ? std::atoi(argv[2]) : 1);
    std::string err;
    ThreadPool pool;
    auto img = Image::fromBytes(readFile(argv[1], err), argv[1], err);
    if (!img) { std::printf("%s\n", err.c_str()); return 2; }
    Program prog(img.get());
    Analyzer(prog, pool).run();
    if (roll(0, 1)) prog.rebase(img->is64() ? 0 : 0x400000);
    const Listing list(prog);
    const Search  search(prog, list, pool);
    Search::Progress p;
    const i64 rows = list.rowCount();

    size_t insns = 0, codeRows = 0, items = 0;
    std::vector<Hit> of[5];
    std::vector<std::string> text((size_t)rows);
    for (i64 r = 0; r < rows; ++r) {
        text[r] = list.row(r);
        const auto i = list.info(r);
        if (i.insn) {
            ++codeRows;
            const auto own = list.info(list.itemRow(i.insn->address));
            check(own.insn && own.insn->address == i.insn->address, "row " + std::to_string(r) + " of the instruction at " + hex(i.insn->address));
        }
        if (i.item) { ++items; check(list.itemRow(img->rvaToVA(i.rva)) == r && list.addressOf(r) == img->rvaToVA(i.rva), "row of the data at " + hex(i.rva)); }
        const Hit h{r, i.rva};
        if (i.insn) of[0].push_back(h);
        if (i.item && i.explored) of[1].push_back(h);
        if (i.insn || (i.item && i.explored)) of[2].push_back(h);
        if (i.item && !i.explored) of[3].push_back(h);
    }
    for (const auto& [va, fn] : prog.functions()) insns += fn.insns.size();
    check(codeRows == insns, std::to_string(codeRows) + " code rows for " + std::to_string(insns) + " instructions");
    for (Kind k : {Kind::Code, Kind::Data, Kind::Explored, Kind::Unexplored, Kind::NoFunction}) {
        Query q;
        q.kind = k;
        auto& want = of[(int)k];
        const auto got = search.all(q, ~size_t(0), p);
        if (k == Kind::NoFunction) want = got;
        check(got == want, "all of kind " + std::to_string((int)k) + ": " + std::to_string(got.size()) + " for " + std::to_string(want.size()));
        for (int i = 0; i < rounds; ++i) {
            const Hit at{roll(0, rows - 1)};
            const bool up = roll(0, 1) != 0;
            bool w1, w2;
            check(search.next(q, at, up, p, w1) == naiveNext(want, at.row, up, false, w2, [](const Hit& h) { return h.row; }) && !w1, "next of kind " + std::to_string((int)k));
        }
    }

    size_t found = 0;
    for (int i = 0; i < rounds; ++i) {
        Query q;
        q.kind = Kind::Text;
        q.matchCase = roll(0, 1) != 0;
        q.wholeWord = roll(0, 1) != 0;
        const std::string& from = text[(size_t)roll(0, rows - 1)];
        const size_t skip = Listing::textFrom(from);
        if (i % 4 == 0 || from.size() < skip + 8) {
            static const char* const kSome[] = {"mov", "rcx", "ECX", "retn", "; ", "offset", "\"", "xmm0", "sub_", "0x10", "nothing like this", "Call"};
            q.text = kSome[roll(0, 11)];
        } else { const i64 a = roll((i64)skip, (i64)from.size() - 4); q.text = from.substr((size_t)a, (size_t)roll(1, 12)); }
        if (i % 7 == 3) { q.regex = true; q.text = i % 2 ? "(mov|lea) +[re]c[xx], .*\\+" : "\\b(ja|jb) "; }
        std::vector<Hit> want;
        const std::regex re(q.regex ? q.text : "x", q.matchCase ? std::regex::ECMAScript : std::regex::ECMAScript | std::regex::icase);
        for (i64 r = 0; r < rows; ++r) {
            const std::string s = q.matchCase ? text[r] : lower(text[r]), n = q.matchCase ? q.text : lower(q.text);
            const size_t base = Listing::textFrom(text[r]);
            const auto put = [&](size_t a, size_t b) {
                if (q.wholeWord && !wholeWord(text[r], a, b)) return false;
                want.push_back({r, (u32)img->vaToRVA(*list.addressOf(r)), (int)a, (int)b});
                return true;
            };
            if (q.regex) {
                const std::string t = text[r].substr(base);
                std::smatch m;
                if (std::regex_search(t, m, re)) put(base + m.position(), base + m.position() + m.length());
            } else {
                std::optional<std::pair<size_t, size_t>> first;
                for (const std::string& t : {n, q.matchCase ? escapeC(q.text) : lower(escapeC(q.text))})
                    for (size_t a = s.find(t, base); a != std::string::npos; a = s.find(t, a + 1))
                        if (!q.wholeWord || wholeWord(text[r], a, a + t.size())) { if (!first || a < first->first) first = std::pair(a, a + t.size()); break; }
                if (first) want.push_back({r, (u32)img->vaToRVA(*list.addressOf(r)), (int)first->first, (int)first->second});
            }
        }
        found += want.size();
        const auto got = search.all(q, ~size_t(0), p);
        check(got == want, "text \"" + q.text + "\" case " + std::to_string(q.matchCase) + " word " + std::to_string(q.wholeWord) + ": " + std::to_string(got.size()) + " for " + std::to_string(want.size()));
        for (int k = 0; k < 8; ++k) {
            const Hit at = want.empty() || k % 2 ? Hit{roll(0, rows - 1)} : want[(size_t)roll(0, (i64)want.size() - 1)];
            const bool up = roll(0, 1) != 0;
            bool w1, w2;
            const auto a = search.next(q, at, up, p, w1), b = naiveNext(want, at.row, up, true, w2, [](const Hit& h) { return h.row; });
            check(a == b && (w1 == w2), "next text \"" + q.text + "\" from row " + std::to_string(at.row));
        }
    }
    std::printf("  text: %zu hits\n", found);

    const auto strings = findStrings(prog, pool);
    size_t escaped = 0;
    for (size_t i = 0; i < strings.size() && escaped < 200; ++i) {
        const std::string plain = stringText(*img, strings[i]), shown = escapeC(plain);
        check(unescapeC(shown) == plain, "back from " + shown);
        if (shown == plain || plain.size() > 60) continue;
        ++escaped;
        const auto finds = [&](const std::string& what) { const auto got = filterStrings(*img, strings, what); return std::binary_search(got.begin(), got.end(), (u32)i); };
        for (const std::string& what : {plain, shown, shown.substr(shown.size() / 2 + (shown[shown.size() / 2 - 1] == '\\')), "\"" + shown + "\"", "L\"" + shown + "\"", "\"" + shown + "\",0"}) check(finds(what), "the filter does not find " + what);
        const i64 row = list.itemRow(img->rvaToVA(strings[i].rva));
        if (row < 0 || text[(size_t)row].find(shown) == std::string::npos) continue;
        for (const std::string& what : {plain, shown}) {
            Query q;
            q.kind = Kind::Text;
            q.text = what;
            const auto m = TextMatcher(q).find(text[(size_t)row]);
            check(m && text[(size_t)row].substr((size_t)m->first, (size_t)(m->second - m->first)) == shown, "the text search does not find " + what);
        }
    }
    std::printf("  strings: %zu with quotes, backslashes or line breaks\n", escaped);

    found = 0;
    const u8* mem = img->imageData();
    for (int i = 0; i < rounds; ++i) {
        const auto& s = img->sections()[(size_t)roll(0, (i64)img->sections().size() - 1)];
        const i64 size = std::min<i64>(s.rawSize, s.virtualSize);
        if (size < 32) continue;
        const i64 n = roll(1, 9), at = (i64)s.rva + roll(0, size - n);
        std::string t;
        for (i64 k = 0; k < n; ++k) {
            const u8 b = mem[at + k];
            char c[8];
            std::snprintf(c, sizeof c, "%02X", b);
            const i64 how = roll(0, 9);
            if (how == 0) t += "??"; else if (how == 1) t += std::string(1, c[0]) + "?"; else if (how == 2) t += std::string("?") + c[1]; else t += c;
            if (roll(0, 2)) t += ' ';
        }
        Query q;
        if (!parseBytes(t, false, q).empty()) continue;
        std::vector<Hit> want;
        for (const auto& a : img->sections()) {
            const i64 to = std::min<i64>((i64)a.rva + std::min(a.rawSize, a.virtualSize), (i64)img->imageSize());
            for (i64 r = (i64)a.rva; r + (i64)q.bytes.size() <= to; ++r) {
                bool ok = true;
                for (size_t k = 0; k < q.bytes.size() && ok; ++k) ok = (mem[r + k] & q.mask[k]) == q.bytes[k];
                if (ok) want.push_back({list.itemRow(img->rvaToVA((RVA)r)), (u32)r});
            }
        }
        std::sort(want.begin(), want.end(), [](const Hit& a, const Hit& b) { return a.rva < b.rva; });
        found += want.size();
        check(!want.empty() && search.all(q, ~size_t(0), p) == want, "bytes " + t + " (" + bytesText(q) + ")");
        const size_t most = (size_t)roll(1, (i64)want.size());
        check(search.all(q, most, p) == std::vector<Hit>(want.begin(), want.begin() + most), "the first " + std::to_string(most) + " of " + t);
        for (int k = 0; k < 8; ++k) {
            const Hit from = k % 2 ? Hit{0, (u32)roll(0, (i64)img->imageSize() - 1)} : want[(size_t)roll(0, (i64)want.size() - 1)];
            const bool up = roll(0, 1) != 0;
            bool w1, w2;
            check(search.next(q, from, up, p, w1) == naiveNext(want, from.rva, up, true, w2, [](const Hit& h) { return (i64)h.rva; }) && w1 == w2, "next bytes " + t + " from " + hex(from.rva));
        }
    }
    std::printf("  bytes: %zu hits\n", found);

    struct Num { i64 row; i64 value; };
    std::vector<Num> nums;
    for (i64 r = 0; r < rows; ++r) {
        const auto i = list.info(r);
        if (!i.insn && !(i.number && i.size <= 8)) continue;
        for (const auto& l : gui::literals(text[r], true)) {
            const char before = l.from ? text[r][(size_t)l.from - 1] : ' ';
            if (before != '*') nums.push_back({r, before == '-' ? -(i64)l.value : (i64)l.value});
        }
    }
    found = 0;
    for (int i = 0; i < rounds * 4 && !nums.empty(); ++i) {
        const Num& pick = nums[(size_t)roll(0, (i64)nums.size() - 1)];
        if (!pick.value) continue;
        Query q;
        q.kind = Kind::Value;
        check(parseValue(pick.value < 0 ? "-" + hex((u64)-pick.value) : hex((u64)pick.value), false, q.value) && q.value == (u64)pick.value, "parsing " + hex((u64)pick.value));
        std::set<i64> want, got, more;
        for (const Num& n : nums) if (n.value == pick.value) want.insert(n.row);
        for (const Hit& h : search.all(q, ~size_t(0), p)) got.insert(h.row);
        found += got.size();
        for (i64 r : want) check(got.count(r) != 0, "value " + hex(q.value) + " missed in " + text[r]);
        for (i64 r : got) if (!want.count(r)) more.insert(r);
        for (i64 r : more) {
            const auto in = list.info(r);
            u64 raw = 0;
            if (in.item) std::memcpy(&raw, mem + in.rva, std::min<u32>(in.size, 8));
            bool same = false;
            for (const Num& n : nums) if (n.row == r) for (int bits : {8, 16, 32})
                same |= (i64)(q.value << (64 - bits)) == (i64)((u64)n.value << (64 - bits)) && ((i64)(q.value << (64 - bits)) >> (64 - bits) == (i64)q.value || !(q.value >> bits));
            const bool fine = same || img->vaInImage(q.value) || (in.item && in.size == 16) || (in.item && ((u32)raw == q.value || raw >> 32 == q.value)) || (in.item && (i64)q.value < 0);
            check(fine, "value " + hex(q.value) + " should not be in " + text[r]);
        }
    }
    std::printf("  values: %zu hits\n", found);

    std::vector<const Function*> fns;
    for (const auto& [va, fn] : prog.functions()) if (fn.insns.size() > 3) fns.push_back(&fn);
    static const char* const k64[] = {"rax", "rcx", "rdx", "rbx", "rsi", "rdi", "r8", "r9", "r10", "r14", "ecx", "al", "xmm0", "xmm6", "rsp"};
    static const char* const k32[] = {"eax", "ecx", "edx", "ebx", "esi", "edi", "cl", "ax", "xmm0", "esp", "ebp"};
    size_t paths = 0, open = 0;
    for (int i = 0; i < rounds * 60 && !fns.empty(); ++i) {
        const Function& fn = *fns[(size_t)roll(0, (i64)fns.size() - 1)];
        const std::string name = img->is64() ? k64[roll(0, 14)] : k32[roll(0, 10)];
        const ZydisRegister reg = registerNamed(name);
        const size_t at = (size_t)roll(0, (i64)fn.insns.size() - 1);
        const bool def = roll(0, 1) != 0;
        constexpr VA kOpen = ~VA(0);
        std::vector<std::set<VA>> state(fn.blocks.size());
        const auto into = [&](size_t b) {
            std::set<VA> s;
            const auto& nb = def ? fn.blocks[b].preds : fn.blocks[b].succs;
            if (def ? fn.blocks[b].start == fn.entry : nb.empty()) s.insert(kOpen);
            for (VA v : nb) {
                const size_t i = fn.blockIndex(v);
                if (i == fn.kNoBlock) { if (!def) s.insert(kOpen); }
                else s.insert(state[i].begin(), state[i].end());
            }
            return s;
        };
        const auto across = [&](size_t b, std::set<VA> s, std::optional<size_t> stop) {
            const auto& bb = fn.blocks[b];
            for (size_t k = 0; k < bb.insnCount; ++k) {
                const size_t n = def ? bb.firstInsn + k : bb.firstInsn + bb.insnCount - 1 - k;
                if (stop && n == *stop) return s;
                const auto fx = registerEffect(prog, fn, fn.insns[n], reg);
                if (def ? fx.writes : fx.reads) s = {fn.insns[n].address};
                else if (!def && fx.replaces) s.clear();
            }
            return s;
        };
        for (bool again = true; again;) {
            again = false;
            for (size_t b = 0; b < fn.blocks.size(); ++b)
                if (auto s = across(b, into(b), std::nullopt); s != state[b]) { state[b] = std::move(s); again = true; }
        }
        size_t home = 0;
        while (home + 1 < fn.blocks.size() && fn.blocks[home + 1].firstInsn <= at) ++home;
        std::set<VA> want = across(home, into(home), at);
        const auto got = traceRegister(prog, fn, fn.insns[at].address, reg, def);
        std::set<VA> have(got.at.begin(), got.at.end());
        if (got.open) { have.insert(kOpen); ++open; }
        paths += got.at.size();
        check(have == want && got.at.size() + got.open == have.size(), std::string(def ? "definition" : "use") + " of " + name + " at " + hex(fn.insns[at].address) + ": " + std::to_string(have.size()) + " for " + std::to_string(want.size()));
    }
    std::printf("  registers: %zu places, %zu open ends\n", paths, open);

    const auto bytes = [](const char* s, bool wide = false) { Query q; const std::string e = parseBytes(s, wide, q); return e.empty() ? bytesText(q) : "! " + e; };
    check(bytes("48 8B ?? 10") == "48 8B ?? 10", "bytes 1");
    check(bytes("488b0510") == "48 8B 05 10", "bytes 2");
    check(bytes("48 8B ? ? ? ? 4? ?1") == "48 8B ?? ?? ?? ?? 4? ?1", "bytes 3");
    check(bytes("\\x48\\x8B\\x05") == "48 8B 05", "bytes 4");
    check(bytes("0x48, 0x8B,0x05") == "48 8B 05", "bytes 5");
    check(bytes("\"Ab\" 00") == "41 62 00", "bytes 6");
    check(bytes("\"Ab\"", true) == "41 00 62 00", "bytes 7");
    check(bytes("\"Ab")[0] == '!' && bytes("48 \"Ab", true)[0] == '!', "missing closing quote");
    check(bytes("48 \"\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80\" ??", true) == "48 E9 00 2D 4E 3D D8 00 DE ??", "UTF-16LE");
    check(bytes("\"\xC3\xA9\"") == "C3 A9", "raw quoted bytes");
    check(bytes("\"\xC3\"", true)[0] == '!' && bytes("\"\xED\xA0\x80\"", true)[0] == '!', "invalid UTF-8");
    for (const char* s : {"", "  ", "?? ??", "48 zz", "488", "\"\"", "x", "\\x"}) check(bytes(s)[0] == '!', std::string("bytes should be refused: ") + s);
    const auto value = [](const char* s, bool dec) { u64 v = 0; return parseValue(s, dec, v) ? hex(v) : "!"; };
    check(value("1F4", false) == "1F4" && value("0x1f4", false) == "1F4" && value("1F4h", false) == "1F4" && value("500", true) == "1F4", "values 1");
    check(value("-8", false) == "FFFFFFFFFFFFFFF8" && value("-1", true) == "FFFFFFFFFFFFFFFF" && value("FFFFFFFFFFFFFFFF", false) == "FFFFFFFFFFFFFFFF", "values 2");
    for (const char* s : {"", "-", "0x", "12G", "10000000000000000"}) check(value(s, false) == "!", std::string("value should be refused: ") + s);
    check(value("1F4", true) == "!" && value("18446744073709551616", true) == "!" && value("18446744073709551615", true) == "FFFFFFFFFFFFFFFF", "values 3");

    p.stop.store(true);
    bool w;
    Query q;
    q.kind = Kind::Text;
    q.text = "nothing like this";
    check(!search.next(q, {}, false, p, w) && search.all(q, 10, p).empty(), "stop");
    std::printf("search check: %lld rows, %zu unexplored, %zu outside functions, %zu checks, %zu failed\n", (long long)rows, of[3].size(), of[4].size(), g_checks, g_bad);
    return g_bad ? 1 : 0;
}
