#include "core/Demangle.h"
#include <chrono>
#include <cstdio>
#include <fstream>
#include <string>

static std::string near(const std::string& s, const std::string& other) {
    size_t i = 0;
    while (i < s.size() && i < other.size() && s[i] == other[i]) ++i;
    const size_t from = i > 60 ? i - 60 : 0;
    return s.substr(from, 160);
}

static std::string shortened(std::string s) {
    const auto all = [&](const std::string& a, const std::string& b) { for (size_t i; (i = s.find(a)) != std::string::npos;) s.replace(i, a.size(), b); };
    all("std::__1::", "std::");
    all("std::basic_string<char,std::char_traits<char>,std::allocator<char>>", "std::string");
    return s;
}

int main(int argc, char** argv) {
    std::ifstream f(argc > 1 ? argv[1] : "");
    std::string line;
    size_t n = 0, bad = 0, shown = 0, failed = 0;
    double seconds = 0;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t tab = line.find('\t');
        if (tab == std::string::npos) continue;
        const bool ida = argc > 2;
        const std::string from = line.substr(0, tab), want = ida ? shortened(line.substr(tab + 1, line.find('\t', tab + 1) - tab - 1)) : line.substr(tab + 1);
        const auto t = std::chrono::steady_clock::now();
        std::string got = velocity_dism::demangleLikeLlvm(from);
        velocity_dism::Demangled d;
        velocity_dism::demangle(from, d);
        if (ida) got = d.full;
        seconds += std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count();
        ++n;
        if (got == want) continue;
        ++bad;
        if (got == from) ++failed;
        if (shown++ < (ida ? 40 : 6)) std::printf("%s\n  want %s\n  got  %s\n", from.c_str(), near(want, got).c_str(), near(got, want).c_str());
    }
    std::printf("%zu names, %zu different (%zu not understood), %.2f us each\n", n, bad, failed, n ? seconds * 1e6 / n : 0);
    return bad != 0;
}
