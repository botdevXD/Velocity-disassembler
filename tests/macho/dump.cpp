#include "image/Image.h"
#include <cstdio>
#include <cstring>
#include <string>
using namespace velocity_dism;

int main(int argc, char** argv) {
    if (argc < 3) return 2;
    std::string err;
    if (!std::strcmp(argv[1], "--cut")) {
        const FileBytes all = readFile(argv[2], err);
        const int steps = argc > 3 ? std::atoi(argv[3]) : 200;
        u64 seed = 88172645463325252ull;
        const auto rnd = [&] { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; };
        int loaded = 0;
        for (int i = 0; i < steps; ++i) {
            FileBytes v = all;
            if (i % 3 == 0) v.resize(1 + rnd() % v.size());
            for (int k = 0; i % 3 && k < 1 + i % 5; ++k) v[rnd() % std::min<size_t>(v.size(), i % 3 == 1 ? 4096 : v.size())] = (u8)rnd();
            if (Image::fromBytes(v, "x", err)) ++loaded;
        }
        std::printf("%d damaged files, %d still load\n", steps, loaded);
        return 0;
    }
    const auto img = Image::load(argv[1], err);
    if (!img) { std::printf("%s\n", err.c_str()); return 1; }
    std::FILE* f = std::fopen(argv[2], "wb");
    if (!f) return 2;
    const VA base = img->imageBase();
    std::fprintf(f, "B %llX %llX\n", (unsigned long long)base, (unsigned long long)img->entryPoint());
    for (const auto& s : img->sections()) std::fprintf(f, "S %s %llX %X %d%d\n", s.name.c_str(), (unsigned long long)(base + s.rva), s.virtualSize, s.executable, s.writable);
    for (size_t i = 0; i < img->symbolCount(); ++i) std::fprintf(f, "N %llX %s\n", (unsigned long long)(base + img->symbol(i).rva), img->symbol(i).name);
    for (const u32 r : img->functionStarts()) std::fprintf(f, "F %llX\n", (unsigned long long)(base + r));
    for (const u32 r : img->relocs()) {
        const u64 v = img->is64() ? *img->read<u64>(base + r) : *img->read<u32>(base + r);
        const char* n = img->importAt(base + r);
        if (n) std::fprintf(f, "I %llX %s\n", (unsigned long long)(base + r), n);
        else std::fprintf(f, "R %llX %llX\n", (unsigned long long)(base + r), (unsigned long long)v);
    }
    for (const auto& e : img->exports()) std::fprintf(f, "E %llX %s%s%s\n", (unsigned long long)e.va, e.name.c_str(), e.isForwarder ? " > " : "", e.forwarder.c_str());
    for (const auto& i : img->imports()) std::fprintf(f, "L %llX %s %s\n", (unsigned long long)i.iatVA, i.dll.c_str(), i.name.c_str());
    for (const auto& [fn, pad] : img->landingPads()) std::fprintf(f, "P %llX %llX\n", (unsigned long long)(base + fn), (unsigned long long)(base + pad));
    for (const auto& [from, to] : img->pieces()) std::fprintf(f, "C %llX %llX\n", (unsigned long long)(base + from), (unsigned long long)(base + to));
    std::fclose(f);
    return 0;
}
