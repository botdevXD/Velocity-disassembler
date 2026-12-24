#include "core/Undecorate.h"
#include "core/Xpress.h"
#include <windows.h>
#include <compressapi.h>
#include <dbghelp.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <random>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "cabinet.lib")
#pragma comment(lib, "dbghelp.lib")

using namespace velocity_dism;
using Bytes = std::vector<u8>;

static std::mt19937 g_rng(1);
static size_t g_wrong = 0;
static void need(bool ok, const char* what, size_t n) { if (!ok && ++g_wrong < 10) std::printf("WRONG: %s, %zu bytes\n", what, n); }

static Bytes windowsPack(const Bytes& raw) {
    COMPRESSOR_HANDLE h = nullptr;
    CreateCompressor(COMPRESS_ALGORITHM_XPRESS_HUFF, nullptr, &h);
    Bytes out(raw.size() + 0x10000);
    SIZE_T n = 0;
    if (!Compress(h, raw.data(), raw.size(), out.data(), out.size(), &n)) n = 0;
    CloseCompressor(h);
    out.resize(n);
    return out;
}

static bool windowsUnpack(const Bytes& packed, Bytes& out) {
    DECOMPRESSOR_HANDLE h = nullptr;
    CreateDecompressor(COMPRESS_ALGORITHM_XPRESS_HUFF, nullptr, &h);
    SIZE_T n = 0;
    const bool ok = Decompress(h, packed.data(), packed.size(), out.data(), out.size(), &n) && n == out.size();
    CloseDecompressor(h);
    return ok;
}

static void compression(const Bytes& raw) {
    const Bytes mine = xpress::pack(raw), theirs = windowsPack(raw);
    Bytes a(raw.size()), b(raw.size()), c(raw.size());
    need(windowsUnpack(mine, a) && a == raw, "Windows can't unpack ours", raw.size());
    need(xpress::unpack(theirs, b.data(), b.size()) && b == raw, "we can't unpack Windows'", raw.size());
    need(xpress::unpack(mine, c.data(), c.size()) && c == raw, "we can't unpack ours", raw.size());
    for (int i = 0; i < 4 && theirs.size() > 40; ++i) {
        Bytes bad = i & 1 ? mine : theirs;
        if (g_rng() % 3) bad[g_rng() % bad.size()] ^= (u8)(1u << g_rng() % 8); else bad.resize(g_rng() % bad.size());
        Bytes out(raw.size());
        xpress::unpack(bad, out.data(), out.size());
    }
}

static Bytes invented() {
    Bytes out(1 + g_rng() % (g_rng() % 8 ? 3000 : 300000));
    const unsigned kind = g_rng() % 5, letters = 1 + g_rng() % 255;
    for (size_t i = 0; i < out.size();) {
        if (kind == 0) out[i++] = (u8)g_rng();
        else if (kind == 1) out[i++] = (u8)(g_rng() % letters);
        else if (kind == 2) out[i++] = (u8)(i / 1000);
        else if (i && g_rng() % 4) {
            const size_t back = 1 + g_rng() % std::min<size_t>(i, kind == 3 ? 70000 : 20);
            for (size_t n = g_rng() % (g_rng() % 50 ? 40 : 70000); n-- && i < out.size(); ++i) out[i] = out[i - back];
        } else out[i++] = (u8)g_rng();
    }
    return out;
}

static std::string windowsName(const std::string& s, DWORD flags) {
    char b[8192];
    return UnDecorateSymbolName(s.c_str(), b, sizeof b, flags) && s != b ? b : "";
}

static void collect(const Bytes& file, std::set<std::string>& names) {
    const auto fits = [](u8 c) { return std::isalnum(c) || std::strchr("?@$_<>", c); };
    for (size_t i = 0; i < file.size(); ++i) {
        const bool type = file[i] == '.' && i + 3 < file.size() && file[i + 1] == '?' && file[i + 2] == 'A';
        if (!type && (file[i] != '?' || (i && file[i - 1] == '.'))) continue;
        const size_t from = i + type;
        size_t to = from;
        while (to < file.size() && file[to] && fits(file[to]) && to - from < 3000) ++to;
        const std::string s(file.begin() + (ptrdiff_t)from, file.begin() + (ptrdiff_t)to);
        if (s.size() > 6 && s.find("@@") != std::string::npos) names.insert(type ? "??_R0" + s + "@8" : s);
        i = std::max(i, to ? to - 1 : to);
    }
}

int main(int argc, char** argv) {
    if (argc < 2) { std::printf("usage: same_check program...\n"); return 2; }
    std::set<std::string> names;
    size_t blocks = 0;
    for (int i = 1; i < argc; ++i) {
        std::ifstream in(argv[i], std::ios::binary);
        const Bytes file{std::istreambuf_iterator<char>(in), {}};
        if (file.empty()) { std::printf("cannot read %s\n", argv[i]); return 2; }
        collect(file, names);
        constexpr size_t kBlock = 4u << 20;
        for (size_t at = 0; at < file.size() && at < 8 * kBlock; at += kBlock, ++blocks) compression({file.begin() + (ptrdiff_t)at, file.begin() + (ptrdiff_t)std::min(file.size(), at + kBlock)});
    }
    for (int i = 0; i < 2000; ++i, ++blocks) compression(invented());
    std::printf("compression: %zu blocks, %zu wrong\n", blocks, g_wrong);

    struct { const char* what; Undecorated how; DWORD flags; size_t other = 0, broken = 0; } modes[] = {
        {"name", {.nameOnly = true}, UNDNAME_NAME_ONLY | UNDNAME_NO_MS_KEYWORDS | 0x8000},
        {"whole", {}, UNDNAME_NO_ACCESS_SPECIFIERS | UNDNAME_NO_MEMBER_TYPE | UNDNAME_NO_MS_KEYWORDS | UNDNAME_NO_FUNCTION_RETURNS | UNDNAME_NO_THISTYPE | UNDNAME_NO_ALLOCATION_LANGUAGE | UNDNAME_NO_THROW_SIGNATURES | 0x8000},
        {"with return", {.returns = true, .tags = true}, UNDNAME_NO_ACCESS_SPECIFIERS | UNDNAME_NO_MEMBER_TYPE | UNDNAME_NO_MS_KEYWORDS | UNDNAME_NO_ALLOCATION_LANGUAGE}};
    bool bad = g_wrong != 0;
    for (auto& m : modes) {
        for (const std::string& s : names) {
            const std::string theirs = windowsName(s, m.flags);
            if (theirs.find("??") != std::string::npos) { ++m.broken; continue; }
            const std::string ours = undecorate(s, m.how);
            if (ours == theirs) continue;
            if (++m.other <= 3) std::printf("  %s\n    Windows %s\n    ours    %s\n", s.substr(0, 300).c_str(), theirs.substr(0, 300).c_str(), ours.substr(0, 300).c_str());
        }
        std::printf("%s: %zu names, %zu differ, %zu that Windows can't decode either\n", m.what, names.size(), m.other, m.broken);
        bad |= m.other * 100 > names.size();
    }
    return bad;
}
