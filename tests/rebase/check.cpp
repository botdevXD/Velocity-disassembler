#include "analysis/Analyzer.h"
#include <cstdio>
#include <string>
#include <vector>

using namespace velocity_dism;
using namespace velocity_dism::analysis;

int main(int argc, char** argv) {
    if (argc != 2) { std::puts("usage: rebase_check <program with import thunks>"); return 2; }
    std::string err;
    auto image = Image::load(argv[1], err);
    if (!image) { std::printf("%s\n", err.c_str()); return 2; }
    ThreadPool pool(4);
    Program prog(image.get());
    Analyzer(prog, pool).run();

    struct Saved { VA rva, slot; std::string import; char ret; };
    std::vector<Saved> saved;
    size_t thunks = 0;
    for (const auto& [va, f] : prog.functions()) {
        const char* name = f.slot ? prog.importName(f.slot) : nullptr;
        saved.push_back({image->vaToRVA(va), f.slot ? image->vaToRVA(f.slot) : 0,
                         name ? name : "", prog.returnKind(va)});
        thunks += f.thunk && name;
    }
    if (!thunks) { std::puts("fixture has no named import thunks"); return 2; }

    const VA original = image->imageBase(), moved = original + 0x1000000;
    size_t checks = 0, bad = 0;
    const auto verify = [&] {
        for (const Saved& s : saved) {
            const Function* f = prog.function(image->rvaToVA(s.rva));
            bool ok = f && f->slot == (s.slot ? image->rvaToVA(s.slot) : 0);
            if (ok && !s.import.empty()) {
                const char* name = prog.importName(f->slot);
                ok = name && s.import == name && prog.returnKind(f->entry) == s.ret;
            }
            ++checks;
            if (!ok) ++bad;
        }
    };
    // Cover positive, negative, zero-base and unchanged-base shifts, and both paths.
    prog.rebase(moved, &pool); verify();
    prog.rebase(original); verify();
    prog.rebase(0, &pool); verify();
    prog.rebase(0); verify();
    prog.rebase(original, &pool); verify();
    std::printf("rebase check: %zu import thunks, %zu checks, %zu failed\n", thunks, checks, bad);
    return bad ? 1 : 0;
}
