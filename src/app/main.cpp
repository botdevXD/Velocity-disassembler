#include "analysis/Analyzer.h"
#include "analysis/Database.h"
#include "analysis/Listing.h"
#include "analysis/Search.h"
#include "analysis/Strings.h"
#include "analysis/Program.h"
#include "core/Failure.h"
#include "core/Log.h"
#include "core/Names.h"
#include "core/ThreadPool.h"
#include "core/Types.h"
#include "core/Stack.h"
#include "decompiler/Decompiler.h"
#include "disasm/Disassembler.h"
#include "image/Image.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <string>
#include <vector>

using namespace velocity_dism;

static bool looksLikeSystemPath(std::string p) {
    std::transform(p.begin(), p.end(), p.begin(),
                   [](unsigned char c) { return (char)std::tolower(c); });
    std::replace(p.begin(), p.end(), '/', '\\');
    return p.find("\\windows\\system32") != std::string::npos ||
           p.find("\\windows\\syswow64") != std::string::npos ||
           p.find("\\windows\\winsxs")   != std::string::npos;
}

static void printSummary(const Image& img) {
    std::printf("== Image ==\n");
    std::printf("  path        : %s\n", img.path().c_str());
    std::printf("  arch        : %s (%s)\n", bitnessName(img.bitness()),
                img.format() == Format::MachO ? "Mach-O" : img.format() == Format::Elf ? "ELF" : img.is64() ? "PE32+" : "PE32");
    std::printf("  image base  : 0x%llX\n", (unsigned long long)img.imageBase());
    std::printf("  entry point : 0x%llX\n", (unsigned long long)img.entryPoint());
    std::printf("  kind        : %s\n", img.isUnix() ? (img.isDll() ? "library" : "program") : img.isDll() ? "DLL" : "EXE");
    std::printf("  sections    : %zu, imports: %zu, exports: %zu\n\n",
                img.sections().size(), img.imports().size(), img.exports().size());
}

static void printSections(const Image& img) {
    std::printf("== Sections ==\n");
    for (const auto& s : img.sections()) {
        char flags[4] = {s.readable ? 'r' : '-', s.writable ? 'w' : '-',
                         s.executable ? 'x' : '-', 0};
        std::printf("  %-8s 0x%08llX  vsize 0x%-8X raw 0x%-8X %s\n", s.name.c_str(),
                    (unsigned long long)s.rva, s.virtualSize, s.rawSize, flags);
    }
    std::printf("\n");
}

static void printFunctions(const analysis::Program& prog, size_t limit) {
    std::vector<const analysis::Function*> fns;
    for (auto& [va, fn] : prog.functions()) fns.push_back(&fn);
    std::sort(fns.begin(), fns.end(), [](auto* a, auto* b) {
        return a->insns.size() > b->insns.size();
    });
    std::printf("== Functions (top %zu of %zu, by size) ==\n", limit, fns.size());
    std::printf("  %-18s %-28s %6s %6s %s\n", "address", "name", "blocks", "insns", "flags");
    for (size_t i = 0; i < fns.size() && i < limit; ++i) {
        const auto* f = fns[i];
        std::string flags;
        if (f->thunk) flags += "thunk ";
        if (f->hasUnresolvedIndirect) flags += "indirect ";
        std::printf("  0x%016llX %-28s %6zu %6zu %s\n",
                    (unsigned long long)f->entry, f->name.c_str(),
                    f->blocks.size(), f->insns.size(), flags.c_str());
    }
    std::printf("\n");
}

static void dumpFunction(const analysis::Program& prog, const Image& img,
                         const analysis::Function& fn) {
    disasm::Disassembler dis(img.bitness());
    std::printf("== %s  (0x%llX - 0x%llX, %zu blocks) ==\n", fn.name.c_str(),
                (unsigned long long)fn.entry, (unsigned long long)fn.end,
                fn.blocks.size());

    for (const auto& b : fn.blocks) {
        std::printf("loc_%llX:", (unsigned long long)b.start);
        if (!b.preds.empty()) {
            std::printf("   ; preds:");
            for (VA p : b.preds) std::printf(" 0x%llX", (unsigned long long)p);
        }
        std::printf("\n");

        for (size_t i = 0; i < b.insnCount; ++i) {
            const disasm::Instruction& insn = fn.insns[b.firstInsn + i];
            std::string text = dis.format(insn);
            std::printf("    0x%llX  %s", (unsigned long long)insn.address, text.c_str());
            if (insn.hasTarget) {
                std::string nm = prog.nameForVA(insn.target);
                if (!nm.empty() && nm.rfind("loc_", 0) != 0)
                    std::printf("   ; %s", nm.c_str());
            }
            std::printf("\n");
        }
        if (!b.succs.empty()) {
            std::printf("      -> ");
            for (VA s : b.succs) std::printf("0x%llX ", (unsigned long long)s);
            std::printf("\n");
        }
        std::printf("\n");
    }
}

static void printXrefs(const analysis::Program& prog, const analysis::Listing& list, VA va) {
    const auto xr = prog.xrefsTo(va);
    std::printf("== xrefs to %s (0x%llX): %zu ==\n", prog.refName(va).c_str(), (unsigned long long)va, xr.size());
    for (const auto& x : xr)
        std::printf("  %-4s %s  %-28s %s\n", x.from < va ? "Up" : "Down", analysis::xrefLetter(x.kind),
                    prog.where(x.from).c_str(), list.textAt(x.from).c_str());
    std::printf("\n");
}

static void printStrings(const analysis::Program& prog, ThreadPool& pool, const std::string& find, size_t limit) {
    const Image& img = *prog.image();
    auto t0 = std::chrono::steady_clock::now();
    const auto all = analysis::findStrings(prog, pool);
    auto t1 = std::chrono::steady_clock::now();
    const auto hits = analysis::filterStrings(img, all, find);
    auto t2 = std::chrono::steady_clock::now();
    std::printf("== Strings: %zu found in %.0f ms, %zu match \"%s\" in %.0f ms ==\n", all.size(),
                std::chrono::duration<double, std::milli>(t1 - t0).count(), hits.size(), find.c_str(),
                std::chrono::duration<double, std::milli>(t2 - t1).count());
    std::map<std::string, size_t> per;
    for (const auto& s : all) {
        const std::string w = prog.where(img.rvaToVA(s.rva));
        ++per[w.substr(0, w.find(':'))];
    }
    for (const auto& [sec, n] : per) std::printf("  %-10s %zu\n", sec.c_str(), n);
    for (size_t i = 0; i < hits.size() && i < limit; ++i) {
        const auto& s = all[hits[i]];
        std::printf("  %s %s %5u  %s\n", prog.where(img.rvaToVA(s.rva)).c_str(), s.wide ? "W" : "A", s.len,
                    analysis::escapeC(analysis::stringText(img, s, 160)).c_str());
    }
    std::printf("\n");
}

static bool g_unwinds = true, g_untangle = true;

static decomp::Tweaks tweaksOf(const analysis::Database& db, const analysis::Program& prog, const analysis::Function& fn) {
    const auto it = db.functions.find(prog.image()->vaToRVA(fn.entry));
    if (it == db.functions.end()) return {{}, {}, {}, g_unwinds, g_untangle};
    return {{it->second.plain.begin(), it->second.plain.end()}, it->second.variables, it->second.notes, g_unwinds, g_untangle};
}

static void exportC(analysis::Program& prog, const analysis::Database& db, ThreadPool& pool, const std::string& path) {
    using clock = std::chrono::steady_clock;
    auto t0 = clock::now();

    std::vector<const analysis::Function*> fns;
    for (auto& [va, fn] : prog.functions()) fns.push_back(&fn);

    std::ofstream f(path, std::ios::binary);
    f << "// Decompiled by Velocity Dism\n";
    f << "// image: " << prog.image()->path() << "  arch: "
      << bitnessName(prog.image()->bitness()) << "\n";
    f << "// functions: " << fns.size() << "\n\n";
    f << "typedef unsigned char  _BYTE;\n"
         "typedef unsigned short _WORD;\n"
         "typedef unsigned int   _DWORD;\n"
         "typedef unsigned long long _QWORD;\n\n";

    constexpr size_t kBatch = 256;
    std::vector<std::string> outs(kBatch);
    for (size_t base = 0; base < fns.size(); base += kBatch) {
        size_t count = std::min(kBatch, fns.size() - base);
        pool.parallelFor(0, count, [&](size_t j) {
            decomp::Decompiler dec(prog);
            outs[j] = dec.decompile(*fns[base + j], tweaksOf(db, prog, *fns[base + j]));
        });
        for (size_t j = 0; j < count; ++j) {
            f << "// 0x" << std::hex << fns[base + j]->entry << std::dec << "\n";
            f << outs[j] << "\n";
            outs[j].clear();
            outs[j].shrink_to_fit();
        }
    }
    double sec = std::chrono::duration<double>(clock::now() - t0).count();
    std::printf("wrote %zu functions to %s in %.3f s (%u threads, batched)\n",
                fns.size(), path.c_str(), sec, pool.size());
}

static void exportAsm(const analysis::Program& prog, const Image& img,
                      const std::string& path, ThreadPool& pool) {
    analysis::Listing list(prog);
    std::ofstream f(path, std::ios::binary);
    f << "; Disassembly by Velocity Dism\n; image: " << img.path() << "\n\n";
    list.write(f, pool);
    std::printf("wrote %lld lines to %s\n", (long long)list.rowCount(), path.c_str());
}

static void printListing(const analysis::Listing& list, VA va, i64 count) {
    i64 r = list.rowForVA(va);
    if (r < 0) { std::printf("0x%llX is not in the listing\n", (unsigned long long)va); return; }
    for (i64 k = std::max<i64>(0, r - 5); k < std::min(r + count, list.rowCount()); ++k)
        std::printf("%s%s\n", k == r ? "> " : "  ", list.row(k).c_str());
    std::printf("\n");
}

static void printFound(const analysis::Program& prog, const analysis::Listing& list, ThreadPool& pool, const std::string& how, const std::string& what) {
    analysis::Query q;
    using Kind = analysis::Query::Kind;
    std::string bad;
    if (how == "--find-bytes") bad = analysis::parseBytes(what, false, q);
    else if (how == "--find-value") { q.kind = Kind::Value; if (!analysis::parseValue(what, false, q.value)) bad = "\"" + what + "\" is not a hex number"; }
    else if (how == "--find-stray") q.kind = Kind::NoFunction;
    else { q.kind = Kind::Text; q.text = what; q.regex = how == "--find-regex"; }
    if (!bad.empty()) { std::printf("%s %s: %s\n", how.c_str(), what.c_str(), bad.c_str()); return; }
    analysis::Search search(prog, list, pool);
    analysis::Search::Progress p;
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<analysis::Search::Hit> hits;
    try { hits = search.all(q, 1000000, p); }
    catch (const std::regex_error&) { std::printf("%s %s: not a valid regular expression\n", how.c_str(), what.c_str()); return; }
    std::printf("== %s %s: %zu found in %.0f ms ==\n", how.c_str(), what.c_str(), hits.size(),
                std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
    for (size_t i = 0; i < hits.size() && i < 8; ++i)
        std::printf("  %-28s %s\n", prog.where(prog.image()->rvaToVA(hits[i].rva)).c_str(), list.row(hits[i].row).c_str());
}

static int checkListing(const analysis::Program& prog, const analysis::Listing& list) {
    size_t checked = 0, bad = 0;
    auto check = [&](VA at, i64 r) {
        char want[32];
        std::snprintf(want, sizeof(want), prog.image()->is64() ? ":%016llX " : ":%08llX ",
                      (unsigned long long)at);
        std::string text = list.row(r);
        ++checked;
        if ((r < 0 || text.find(want) == std::string::npos) && ++bad < 10)
            std::printf("bad row for %s: %s\n", want, text.c_str());
    };
    size_t n = 0;
    for (const auto& [va, fn] : prog.functions())
        for (size_t i = 0; i < fn.insns.size(); ++i) {
            if (n++ % 997) continue;
            VA at = fn.insns[i].address;
            const analysis::Function* own = prog.functionContaining(at);
            i64 r = list.rowForVA(at);
            check(at, own && at == own->entry ? r + 6 : r);
            ++checked;
            if (const auto back = list.addressOf(r); (!back || *back != at) && ++bad < 10)
                std::printf("row of 0x%llX says 0x%llX\n", (unsigned long long)at, (unsigned long long)back.value_or(0));
        }
    n = 0;
    for (const auto& d : prog.dataItems()) {
        VA at = prog.image()->rvaToVA(d.rva);
        if (n++ % 37 || prog.isCodeByte(at) || !prog.image()->sectionForVA(at)) continue;
        i64 r = list.rowForVA(at);
        ++checked;
        if (r < 0 && ++bad < 10) std::printf("no row for data 0x%llX\n", (unsigned long long)at);
    }
    std::printf("listing check: %zu checked, %zu bad\n", checked, bad);
    return bad ? 5 : 0;
}

static int sampleDecompile(const analysis::Program& prog, ThreadPool& pool, size_t want, double limit, const std::string& file) {
    using clock = std::chrono::steady_clock;
    std::vector<const analysis::Function*> all, pick;
    for (auto& [va, fn] : prog.functions()) all.push_back(&fn);
    if (all.empty()) return 0;
    want = std::min(want, all.size());
    for (size_t i = 0; i < want; ++i) pick.push_back(all[i * all.size() / want]);
    std::vector<const analysis::Function*> big = all;
    const size_t top = std::min<size_t>(big.size(), 40);
    std::partial_sort(big.begin(), big.begin() + top, big.end(), [](auto* a, auto* b) { return a->insns.size() > b->insns.size(); });
    pick.insert(pick.end(), big.begin(), big.begin() + top);

    struct Out { double ms = -1; size_t gotos = 0, lines = 0, odd = 0; std::string error, text; };
    std::vector<Out> outs(pick.size());
    const auto t0 = clock::now();
    pool.parallelFor(0, pick.size(), [&](size_t i) {
        const auto s = clock::now();
        if (std::chrono::duration<double>(s - t0).count() > limit) return;
        try {
            decomp::Decompiler dec(prog);
            const std::string c = dec.decompile(*pick[i], {{}, {}, {}, g_unwinds, g_untangle});
            for (size_t p = 0; (p = c.find("goto LABEL_", p)) != std::string::npos; ++p) ++outs[i].gotos;
            for (const char* w : {"__undefined", "__operand", "__flags_", "?)", "(?"})
                for (size_t p = 0; (p = c.find(w, p)) != std::string::npos; ++p) ++outs[i].odd;
            outs[i].lines = std::count(c.begin(), c.end(), '\n');
            if (!file.empty()) outs[i].text = c;
        } catch (const std::exception& e) { outs[i].error = e.what(); }
        outs[i].ms = std::chrono::duration<double, std::milli>(clock::now() - s).count();
    });
    if (!file.empty()) {
        std::ofstream f(file, std::ios::binary);
        for (auto& o : outs) f << o.text << '\n';
    }
    size_t done = 0, gotos = 0, lines = 0, odd = 0, failed = 0;
    std::vector<size_t> by;
    for (size_t i = 0; i < outs.size(); ++i) {
        if (outs[i].ms < 0) continue;
        ++done; gotos += outs[i].gotos; lines += outs[i].lines; odd += outs[i].odd;
        by.push_back(i);
        if (!outs[i].error.empty() && ++failed <= 10)
            std::printf("  FAILED 0x%llX: %s\n", (unsigned long long)pick[i]->entry, outs[i].error.c_str());
    }
    std::sort(by.begin(), by.end(), [&](size_t a, size_t b) { return outs[a].ms > outs[b].ms; });
    std::printf("sample: %zu of %zu done in %.1f s, %zu failed, %zu lines, %zu gotos, %zu unknown operations\n", done, pick.size(),
                std::chrono::duration<double>(clock::now() - t0).count(), failed, lines, gotos, odd);
    for (size_t i = 0; i < by.size() && i < 8; ++i)
        std::printf("  slowest 0x%llX  %8.1f ms  %zu instructions\n", (unsigned long long)pick[by[i]]->entry, outs[by[i]].ms, pick[by[i]]->insns.size());
    if (!by.empty()) std::printf("  median %.2f ms, 99%% under %.1f ms\n", outs[by[by.size() / 2]].ms, outs[by[by.size() / 100]].ms);
    return failed ? 6 : 0;
}

static int run(int argc, char** argv) {
    if (argc < 2) {
        std::printf("Velocity Dism - static analysis engine\n");
        std::printf("usage: velocity_dism_cli <pe-file or .veldb database> [options]\n");
        std::printf("  --force            analyze even a system path\n");
        std::printf("  --threads N        worker threads (default: half of the logical cores)\n");
        std::printf("  --funcs N          list top N functions (default 40)\n");
        std::printf("  --disasm 0xVA      dump the CFG of the function at VA\n");
        std::printf("  --decompile 0xVA   emit C pseudocode for the function at VA\n");
        std::printf("  --fields           with --decompile: its arguments and the structure members it reads and writes\n");
        std::printf("  --decompile-exports  the same for every exported function\n");
        std::printf("  --no-unwinds       leave out the cleanup code that only runs for exceptions: destructors and __finally\n");
        std::printf("  --no-untangle      show obfuscated functions as they are, with fake branches and calculated constants\n");
        std::printf("  --sample N         decompile N functions across the image, report failures and timing\n");
        std::printf("  --sample-out FILE  write the sampled pseudocode to FILE\n");
        std::printf("  --listing 0xVA N   print N rows of the whole-image listing from VA\n");
        std::printf("  --pdb FILE         take names and types from this PDB (\"auto\": the matching one next to the program)\n");
        std::printf("  --rebase 0xBASE    move the image before printing\n");
        std::printf("  --rename 0xVA NAME name a function or address (can be repeated, \"\" for the default)\n");
        std::printf("  --comment 0xVA TEXT  write a comment at an address\n");
        std::printf("  --string 0xVA      turn the data at an address into a string\n");
        std::printf("  --save-db FILE     save the names and the file itself as a database\n");
        std::printf("  --xrefs 0xVA       list cross-references to VA (can be repeated)\n");
        std::printf("  --rtti             list the names that come from RTTI: classes, vftables, thrown types\n");
        std::printf("  --strings TEXT N   print N strings that contain TEXT (\"\" for all)\n");
        std::printf("  --find-text TEXT   search the listing for text (all --find options can be repeated)\n");
        std::printf("  --find-regex RE    the same with a regular expression\n");
        std::printf("  --find-value HEX   constants, offsets and data with this value\n");
        std::printf("  --find-bytes PAT   bytes, like \"48 8B ?? 10\" or \"\\\"text\\\"\"\n");
        std::printf("  --find-stray       code that belongs to no function\n");
        std::printf("  --export-c FILE    decompile ALL functions to a .c file (parallel)\n");
        std::printf("  --export-asm FILE  write full disassembly listing to FILE\n");
        return 1;
    }

    std::string path = argv[1];
    bool     force    = false;
    unsigned threads  = 0;
    size_t   funcList = 40;
    bool     doFuncs = false;
    std::vector<VA> xrefVAs;
    std::string strFind;
    size_t   strCount = 0;
    bool     doRtti = false;
    bool     doStrings = false;
    std::vector<std::pair<VA, i64>> lists;
    std::vector<std::pair<std::string, std::string>> finds;
    std::vector<VA> decs, dumps;
    bool     doRebase = false, check = false, decExports = false, fields = false;
    size_t   sample   = 0;
    std::string sampleOut;
    VA       newBase  = 0;
    std::string exportC_, exportAsm_, saveDb, pdbPath;
    std::vector<std::pair<VA, std::string>> renames;
    std::vector<std::pair<VA, std::string>> comments;
    std::vector<VA> texts;

    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--force") force = true;
        else if (a == "--threads" && i + 1 < argc) threads = (unsigned)std::strtoul(argv[++i], nullptr, 0);
        else if (a == "--funcs" && i + 1 < argc)   { funcList = std::strtoull(argv[++i], nullptr, 0); doFuncs = true; }
        else if (a == "--disasm" && i + 1 < argc)  dumps.push_back(std::strtoull(argv[++i], nullptr, 0));
        else if (a == "--decompile" && i + 1 < argc) decs.push_back(std::strtoull(argv[++i], nullptr, 0));
        else if (a == "--decompile-exports") decExports = true;
        else if (a == "--no-unwinds") g_unwinds = false;
        else if (a == "--no-untangle") g_untangle = false;
        else if (a == "--pdb" && i + 1 < argc)     pdbPath = argv[++i];
        else if (a == "--fields") fields = true;
        else if (a == "--sample" && i + 1 < argc)  sample = std::strtoull(argv[++i], nullptr, 0);
        else if (a == "--sample-out" && i + 1 < argc) sampleOut = argv[++i];
        else if (a == "--xrefs" && i + 1 < argc)   xrefVAs.push_back(std::strtoull(argv[++i], nullptr, 0));
        else if (a == "--rtti") doRtti = true;
        else if (a == "--strings" && i + 2 < argc) { strFind = argv[++i]; strCount = std::strtoull(argv[++i], nullptr, 0); doStrings = true; }
        else if (a == "--find-stray") finds.push_back({a, ""});
        else if ((a == "--find-text" || a == "--find-regex" || a == "--find-value" || a == "--find-bytes") && i + 1 < argc) { finds.push_back({a, argv[i + 1]}); ++i; }
        else if (a == "--listing" && i + 2 < argc) {
            VA va = std::strtoull(argv[++i], nullptr, 0);
            lists.push_back({va, std::strtoll(argv[++i], nullptr, 0)});
        }
        else if (a == "--rebase" && i + 1 < argc)  { doRebase = true; newBase = std::strtoull(argv[++i], nullptr, 0); }
        else if (a == "--rename" && i + 2 < argc) {
            VA va = std::strtoull(argv[++i], nullptr, 0);
            renames.push_back({va, argv[++i]});
        }
        else if (a == "--string" && i + 1 < argc) texts.push_back(std::strtoull(argv[++i], nullptr, 0));
        else if (a == "--comment" && i + 2 < argc) {
            VA va = std::strtoull(argv[++i], nullptr, 0);
            comments.push_back({va, argv[++i]});
        }
        else if (a == "--save-db" && i + 1 < argc) saveDb = argv[++i];
        else if (a == "--check-listing")           check = true;
        else if (a == "--export-c" && i + 1 < argc)   exportC_ = argv[++i];
        else if (a == "--export-asm" && i + 1 < argc) exportAsm_ = argv[++i];
    }

    if (looksLikeSystemPath(path) && !force) {
        VELOCITY_DISM_ERR("refusing to analyze a system path: %s", path.c_str());
        VELOCITY_DISM_ERR("pass --force if you really mean it (we don't test on system files)");
        return 2;
    }

    std::string err;
    ThreadPool pool(threads);
    const bool isDb = analysis::isDatabase(path);
    analysis::Database   db;
    analysis::PackedFile packed, packedDebug;
    FileBytes            raw;
    if (isDb ? !analysis::loadDatabase(path, db, packed, packedDebug, err) || !analysis::unpackFile(packed, raw, pool, err)
             : (raw = readFile(path, err, &pool)).empty()) { VELOCITY_DISM_ERR("load failed: %s", err.c_str()); return 3; }
    if (!isDb) db.source = path;
    if (looksLikeSystemPath(db.source) && !force) { VELOCITY_DISM_ERR("refusing to analyze a system file: %s", db.source.c_str()); return 2; }
    if (!isDb && !saveDb.empty() && !analysis::packFile(raw, packed, pool, err)) { VELOCITY_DISM_ERR("%s", err.c_str()); return 3; }
    auto img = Image::fromBytes(raw, db.source, err, &pool);
    raw = {};
    if (!img) { VELOCITY_DISM_ERR("load failed: %s", err.c_str()); return 3; }

    printSummary(*img);
    printSections(*img);

    analysis::Program prog(img.get());
    std::shared_ptr<DebugInfo> debug;
    if (pdbPath == "auto") pdbPath = isDb ? "" : pdb::findFor(path);
    if (!pdbPath.empty()) {
        const auto t0 = std::chrono::steady_clock::now();
        debug = pdb::read(pdbPath, *img, pool, err);
        if (!debug) { VELOCITY_DISM_ERR("%s: %s", pdbPath.c_str(), err.c_str()); return 3; }
        const auto id = pdb::idOf(path);
        std::printf("== PDB: %zu functions, %zu variables, %zu types in %.0f ms, %s ==\n", debug->functions().size(), debug->globals().size(), debug->typeCount(),
                    std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count(), id && pdb::matches(pdbPath, *id) ? "made with this program" : "NOT made with this program");
        if (!saveDb.empty() && !analysis::packFile(debug->save(), packedDebug, pool, err)) { VELOCITY_DISM_ERR("%s", err.c_str()); return 3; }
    } else if (packedDebug.size) {
        FileBytes bytes;
        if (!analysis::unpackFile(packedDebug, bytes, pool, err) || !(debug = DebugInfo::load(bytes, err))) { VELOCITY_DISM_ERR("load failed: %s", err.c_str()); return 3; }
    }
    prog.setDebug(debug);
    analysis::Analyzer analyzer(prog, pool);
    analysis::AnalyzerStats st = analyzer.run();

    std::printf("== Analysis ==\n");
    std::printf("  functions    : %zu\n", st.functions);
    std::printf("  basic blocks : %zu\n", st.basicBlocks);
    std::printf("  instructions : %zu\n", st.instructions);
    std::printf("  rounds       : %zu\n", st.rounds);
    std::printf("  classes      : %zu\n", st.classes);
    std::printf("  threads      : %u\n", st.threads);
    std::printf("  time         : %.3f s  (%.0f insns/s)\n\n", st.seconds,
                st.seconds > 0 ? st.instructions / st.seconds : 0.0);

    if (isDb) {
        prog.rebase(db.base, &pool);
        prog.setNames(db.names);
        prog.setComments(db.comments);
        prog.setMadeStrings(db.strings);
        std::printf("== Database: %zu names, %zu changed functions, base 0x%llX, from %s ==\n", prog.names().size(),
                    db.functions.size(), (unsigned long long)db.base, db.source.c_str());
    }
    if (doRebase) prog.rebase(newBase, &pool);
    for (const auto& [va, name] : renames) {
        const std::string why = prog.rename(va, name);
        std::printf("rename 0x%llX: %s\n", (unsigned long long)va, why.empty() ? prog.refName(va).c_str() : why.c_str());
    }
    for (VA va : texts) if (const std::string why = prog.makeString(va); !why.empty()) VELOCITY_DISM_ERR("string 0x%llX: %s", (unsigned long long)va, why.c_str());
    for (const auto& [va, text] : comments) prog.setComment(img->vaToRVA(va), text);
    if (!saveDb.empty()) {
        db.base  = img->imageBase();
        db.names = prog.names();
        db.comments = prog.comments();
        db.strings = prog.madeStrings();
        const auto t0 = std::chrono::steady_clock::now();
        if (!analysis::saveDatabase(saveDb, db, packed, packedDebug, err)) { VELOCITY_DISM_ERR("save failed: %s", err.c_str()); return 7; }
        std::printf("saved %s in %.0f ms\n", saveDb.c_str(), std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
    }
    if (!exportC_.empty())   exportC(prog, db, pool, exportC_);
    if (!exportAsm_.empty()) exportAsm(prog, *img, exportAsm_, pool);
    int rc = 0;
    if (!lists.empty() || check || !xrefVAs.empty() || !finds.empty()) {
        analysis::Listing list(prog, &pool);
        std::printf("== Listing: %lld rows, index %.1f MB ==\n", (long long)list.rowCount(),
                    list.memoryBytes() / 1048576.0);
        for (auto& [va, n] : lists) printListing(list, va, n);
        if (check) rc = checkListing(prog, list);
        for (VA va : xrefVAs) printXrefs(prog, list, va);
        for (const auto& [how, what] : finds) printFound(prog, list, pool, how, what);
    }
    if (doRtti) {
        std::printf("== RTTI: %zu classes, %zu vftables ==\n", prog.rtti().classes, prog.rtti().tables);
        for (const auto& [rva, name] : prog.rtti().names)
            std::printf("  0x%llX %s\t%s\n", (unsigned long long)img->rvaToVA(rva), name.c_str(), prog.fullName(img->rvaToVA(rva)).c_str());
    }
    if (doStrings) printStrings(prog, pool, strFind, strCount);
    if (sample) rc = sampleDecompile(prog, pool, sample, 60, sampleOut);
    if (decExports) {
        for (const auto& e : img->exports()) if (const VA va = e.va; prog.function(va) && std::find(decs.begin(), decs.end(), va) == decs.end()) decs.push_back(va);
        std::vector<VA> callees;
        for (VA d : decs) for (VA c : prog.function(d)->callees)
            if (std::find(decs.begin(), decs.end(), c) == decs.end() && std::find(callees.begin(), callees.end(), c) == callees.end()) callees.push_back(c);
        decs.insert(decs.end(), callees.begin(), callees.end());
    }
    for (VA va : decs) {
        const analysis::Function* fn = prog.functionContaining(va);
        if (!fn) { VELOCITY_DISM_ERR("no function at 0x%llX", (unsigned long long)va); rc = 4; continue; }
        std::printf("// args 0x%04X stack %u ret %u%s\n", fn->argMask, fn->stackArgs, fn->retPop, fn->noreturn ? " noreturn" : "");
        decomp::Decompiler dec(prog);
        decomp::Details det;
        const decomp::Tweaks tweaks = tweaksOf(db, prog, *fn);
        const std::string code = dec.decompile(*fn, tweaks, &det);
        std::printf("%s\n", unmarked(decomp::withNotes(code, decomp::notesOf(prog, *fn, det, tweaks))).c_str());
        if (fields) {
            for (const auto& a : det.args) std::printf("//   %s %s in %s\n", a.type.c_str(), a.name.c_str(), a.where.c_str());
            std::printf("//   returns %s in %s\n", det.ret.c_str(), det.retWhere.empty() ? "nothing" : det.retWhere.c_str());
        }
        if (fields)
            for (const auto& f : det.fields) std::printf("//   %s %+lld: %d bytes%s, %d read, %d written\n", f.var.c_str(), (long long)f.offset, f.size, f.fp ? " float" : "", f.reads, f.writes);
    }
    for (VA va : dumps) {
        const analysis::Function* fn = prog.functionContaining(va);
        if (!fn) { VELOCITY_DISM_ERR("no function at 0x%llX", (unsigned long long)va); rc = 4; continue; }
        dumpFunction(prog, *img, *fn);
    }
    if (doFuncs || (lists.empty() && !check && finds.empty() && xrefVAs.empty() && !doStrings && !sample && decs.empty() && dumps.empty() &&
        exportC_.empty() && exportAsm_.empty()))
        printFunctions(prog, funcList);
    return rc;
}

int main(int argc, char** argv) {
    velocity_dism::useLargeStacks();
    try {
        return run(argc, argv);
    } catch (const std::exception& e) {
        VELOCITY_DISM_ERR("stopped: %s", failureText(e).c_str());
        return 8;
    }
}
