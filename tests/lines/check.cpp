#include "analysis/Analyzer.h"
#include "core/Names.h"
#include "decompiler/Decompiler.h"
#include "disasm/Disassembler.h"
#include "image/Image.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <set>
#include <string>
#include <thread>

using namespace velocity_dism;

namespace {
struct Count { size_t lines = 0, late = 0, early = 0, far = 0, lost = 0, shared = 0, wrong = 0; };
struct Said { std::mutex lock; size_t left = 0; } g_said;

size_t blockOf(const analysis::Function& fn, VA va) {
    const auto b = std::upper_bound(fn.blocks.begin(), fn.blocks.end(), va, [](VA v, const analysis::BasicBlock& x) { return v < x.start; });
    return b == fn.blocks.begin() || va >= std::prev(b)->end ? analysis::Function::kNoBlock : (size_t)(b - fn.blocks.begin()) - 1;
}

void say(const char* what, const analysis::Function& fn, u32 row, VA at, const std::string& line) {
    std::lock_guard<std::mutex> lock(g_said.lock);
    if (!g_said.left) return;
    --g_said.left;
    std::printf("  %s: 0x%llX line %u at 0x%llX: %s\n", what, (unsigned long long)fn.entry, row + 1, (unsigned long long)at, line.c_str());
}

void check(const analysis::Program& prog, const analysis::Function& fn, bool old, Count& c) {
    decomp::Details d;
    const std::string text = decomp::Decompiler(prog).decompile(fn, {}, &d);
    if (!d.body) return;
    std::vector<std::string> lines(1);
    for (const char x : text) if (x == '\n') lines.emplace_back(); else lines.back() += x;

    std::vector<std::vector<u32>> rowsAt(fn.insns.size());
    std::vector<char> acts(fn.insns.size(), 0);
    const auto indexOf = [&](VA va) {
        const auto i = std::lower_bound(fn.insns.begin(), fn.insns.end(), va, [](const disasm::Instruction& x, VA v) { return x.address < v; });
        return i != fn.insns.end() && i->address == va ? (size_t)(i - fn.insns.begin()) : ~size_t(0);
    };
    const disasm::Disassembler decoder(prog.image()->bitness());
    for (const auto& [va, row] : d.places) {
        const size_t i = indexOf(va);
        if (i == ~size_t(0)) continue;
        rowsAt[i].push_back(row);
        ZydisDecodedInstruction in;
        ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
        acts[i] = fn.insns[i].isCall();
        if (decoder.reDecode(fn.insns[i], in, o))
            for (int k = 0; k < in.operand_count_visible; ++k) acts[i] |= o[k].type == ZYDIS_OPERAND_TYPE_MEMORY && (o[k].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
    }
    const auto has = [&](size_t i, u32 row) { return std::find(rowsAt[i].begin(), rowsAt[i].end(), row) != rowsAt[i].end(); };
    const size_t top = fn.blockIndex(fn.entry);

    if (!old) {
        const auto rows = decomp::rowsOf(prog, fn, d, fn.entry);
        if (rows.empty() || (rows[0] != d.head && d.starts[rows[0]] != fn.entry)) { ++c.wrong; say("start of the function", fn, rows.empty() ? 0 : rows[0], fn.entry, ""); }
        for (const auto& i : fn.insns) if (blockOf(fn, i.address) != analysis::Function::kNoBlock && decomp::rowsOf(prog, fn, d, i.address).empty()) { ++c.wrong; say("no line", fn, 0, i.address, ""); }
    }
    for (u32 row = d.body; row < d.rows.size(); ++row) {
        if (!d.rows[row]) continue;
        const VA at = old ? d.rows[row] : d.starts[row];
        ++c.lines;
        const std::string line = row < lines.size() ? lines[row] : "";
        const size_t first = indexOf(at), word = line.find_first_not_of(' ');
        const bool back = word != std::string::npos && line.compare(word, 6, "return") == 0;
        if (first == ~size_t(0)) {
            const analysis::Function* other = at ? prog.functionContaining(at) : nullptr;
            if (!other || other == &fn) { ++c.wrong; say("no instruction", fn, row, at, line); }
            continue;
        }
        const auto shown = decomp::rowsOf(prog, fn, d, at);
        if (std::find(shown.begin(), shown.end(), row) == shown.end() && at != fn.entry) { ++c.wrong; say("shown on another line", fn, row, at, line); }
        c.shared += rowsAt[first].size() > 1;

        const size_t mine = blockOf(fn, at);
        if (mine == analysis::Function::kNoBlock || top == analysis::Function::kNoBlock) continue;
        std::vector<char> seen(fn.blocks.size(), 0);
        std::vector<size_t> todo{top};
        seen[top] = 1;
        bool late = false;
        while (!todo.empty() && !late) {
            const size_t b = todo.back();
            todo.pop_back();
            const auto& block = fn.blocks[b];
            const size_t to = b == mine ? first : (size_t)block.firstInsn + block.insnCount;
            for (size_t i = block.firstInsn; i < to; ++i) late |= acts[i] && has(i, row) && rowsAt[i].size() == 1;
            if (b != mine) for (const VA s : block.succs) if (const size_t n = fn.blockIndex(s); n != analysis::Function::kNoBlock && !seen[n]) { seen[n] = 1; todo.push_back(n); }
        }
        if (late) { ++c.late; say(old ? "old, after its own code" : "after its own code", fn, row, at, line); }

        bool early = false, reached = false, away = false;
        std::fill(seen.begin(), seen.end(), 0);
        std::vector<std::pair<size_t, size_t>> from{{mine, first}};
        while (!from.empty() && !early) {
            const auto [b, start] = from.back();
            from.pop_back();
            const auto& block = fn.blocks[b];
            bool done = false;
            for (size_t i = start; i < (size_t)block.firstInsn + block.insnCount && !done; ++i) {
                const bool own = has(i, row);
                if (own && (acts[i] || fn.insns[i].isReturn() || (!back && (i + 1 == (size_t)block.firstInsn + block.insnCount || fn.insns[i].address == d.rows[row])))) { done = reached = true; break; }
                if (!own && acts[i] && !rowsAt[i].empty()) { early = true; break; }
                away |= !own && b != mine && !rowsAt[i].empty();
            }
            if (!done && !early) for (const VA s : block.succs) if (const size_t n = fn.blockIndex(s); n != analysis::Function::kNoBlock && !seen[n]) { seen[n] = 1; from.push_back({n, fn.blocks[n].firstInsn}); }
        }
        if (early) { ++c.early; say(old ? "old, before the code of another line" : "before the code of another line", fn, row, at, line); }
        else if (!reached) ++c.lost;
        else if (away) { ++c.far; say(old ? "old, far before the line" : "far before the line", fn, row, at, line); }
    }
}
}

int main(int argc, char** argv) {
    if (argc < 2) { std::printf("usage: lines_check program [examples] [old]\n"); return 2; }
    g_said.left = argc > 2 ? std::strtoul(argv[2], nullptr, 10) : 10;
    const bool old = argc > 3;
    std::string err;
    auto image = Image::load(argv[1], err);
    if (!image) { std::printf("%s\n", err.c_str()); return 2; }
    ThreadPool pool(std::max(1u, std::thread::hardware_concurrency() / 2));
    analysis::Program prog(image.get());
    analysis::Analyzer(prog, pool).run();
    std::vector<const analysis::Function*> all;
    for (const auto& [va, f] : prog.functions()) if (f.insns.size() <= 3000) all.push_back(&f);
    const size_t step = std::max<size_t>(1, all.size() / 12000);
    std::mutex lock;
    Count sum;
    std::atomic<size_t> next{0};
    std::vector<std::thread> threads;
    for (unsigned t = std::max(1u, std::thread::hardware_concurrency() / 2); t--;)
        threads.emplace_back([&] {
            Count c;
            for (size_t i; (i = next.fetch_add(step)) < all.size();) check(prog, *all[i], old, c);
            std::lock_guard<std::mutex> l(lock);
            sum.lines += c.lines; sum.late += c.late; sum.early += c.early; sum.lost += c.lost; sum.far += c.far; sum.shared += c.shared; sum.wrong += c.wrong;
        });
    for (auto& t : threads) t.join();
    const auto share = [&](size_t n) { return sum.lines ? 100.0 * n / sum.lines : 0.0; };
    std::printf("lines check: %zu lines, %zu stop after their own code (%.2f%%), %zu before another line's (%.2f%%), %zu far away (%.2f%%), %zu shared, %zu unreachable, %zu wrong\n", sum.lines, sum.late, share(sum.late), sum.early, share(sum.early), sum.far, share(sum.far), sum.shared, sum.lost, sum.wrong);
    return sum.wrong || share(sum.late) > 0.5 || share(sum.early) > 0.5 || share(sum.far) > 0.5 ? 1 : 0;
}
