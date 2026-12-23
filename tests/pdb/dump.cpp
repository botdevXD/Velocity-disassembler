#include "debug/DebugInfo.h"
#include "image/Image.h"
#include <chrono>
#include <cstdio>
using namespace velocity_dism;

int main(int argc, char** argv) {
    if (argc < 3) return 2;
    std::string err;
    const auto img = Image::load(argv[1], err);
    if (!img) { std::printf("%s\n", err.c_str()); return 1; }
    ThreadPool pool;
    const auto t0 = std::chrono::steady_clock::now();
    auto d = pdb::read(argv[2], *img, pool, err);
    if (!d) { std::printf("%s\n", err.c_str()); return 1; }
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    const auto id = pdb::idOf(argv[1]);
    std::printf("%zu functions, %zu variables, %zu types in %.0f ms; %s; found %s\n", d->functions().size(), d->globals().size(), d->typeCount(), ms,
                id && pdb::matches(argv[2], *id) ? "matches" : "does not match", pdb::findFor(argv[1]).c_str());
    const std::vector<u8> saved = d->save();
    const auto again = DebugInfo::load(saved, err);
    if (!again || again->save() != saved) { std::printf("FAILED: does not survive the database: %s\n", err.c_str()); return 1; }
    for (size_t n = 0; n < saved.size(); n += saved.size() / 97 + 1) {
        std::string why;
        if (DebugInfo::load({saved.begin(), saved.begin() + n}, why)) { std::printf("FAILED: read %zu of %zu bytes\n", n, saved.size()); return 1; }
    }
    d = again;
    FILE* f = argc > 3 ? std::fopen(argv[3], "wb") : nullptr;
    if (!f) return 0;
    for (const auto& x : d->functions()) {
        std::fprintf(f, "F %X %X %X %s\n", x.rva, x.size, x.type, d->text(x.name));
        std::fprintf(f, "D %s\n", d->spell(x.type, d->text(x.name)).c_str());
        std::string names;
        for (const auto& n : d->paramNames(x)) names += " " + (n.empty() ? "?" : n);
        std::fprintf(f, "A %X%s\n", x.rva, names.c_str());
        for (u32 i = 0; i < x.locals; ++i) { const auto& l = d->locals(x)[i]; std::fprintf(f, "L %X %s %X %u %d %d\n", x.rva, d->text(l.name), l.type, l.reg, l.offset, l.param); }
    }
    for (const auto& x : d->globals()) std::fprintf(f, "G %X %X %s\n", x.rva, x.type, d->text(x.name));
    for (const auto& x : d->symbols()) std::fprintf(f, "S %X %s\n", x.first, x.second.c_str());
    for (u32 i = 0; i < d->typeCount(); ++i) {
        const auto t = d->type(d->firstType() + i);
        std::fprintf(f, "T %X %d %llu %d %X %s\n", d->firstType() + i, (int)t.kind, (unsigned long long)t.size, t.complete, t.id, t.name.c_str());
        if (t.id != d->firstType() + i) continue;
        for (const auto& m : d->members(t.id)) std::fprintf(f, "M %X %llu %X %s\n", t.id, (unsigned long long)m.offset, m.type, m.base ? "<base>" : m.name.c_str());
        for (const auto& [name, v] : d->values(t.id)) std::fprintf(f, "E %X %lld %s\n", t.id, (long long)v, name.c_str());
    }
    std::fclose(f);
    return 0;
}
