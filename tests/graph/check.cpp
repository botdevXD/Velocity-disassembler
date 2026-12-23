#include "analysis/Analyzer.h"
#include "gui/Graph.h"
#include "image/Image.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <numeric>
#include <random>

using velocity_dism::gui::Graph;

static int g_bad = 0;
static void fail(const char* what, const char* where) { if (++g_bad <= 15) std::printf("  FAILED %s: %s\n", where, what); }

static void check(const Graph& g, const char* where) {
    std::vector<int> byY(g.nodes.size());
    std::iota(byY.begin(), byY.end(), 0);
    std::sort(byY.begin(), byY.end(), [&](int a, int b) { return g.nodes[a].y < g.nodes[b].y; });
    float tallest = 0;
    for (auto& n : g.nodes) tallest = std::max(tallest, n.h);
    for (size_t i = 0; i < byY.size(); ++i) {
        const auto& a = g.nodes[byY[i]];
        if (a.x < -0.5f || a.y < -0.5f || a.x + a.w > g.w + 0.5f || a.y + a.h > g.h + 0.5f) fail("a block is outside", where);
        for (size_t k = i + 1; k < byY.size() && g.nodes[byY[k]].y < a.y + a.h; ++k) {
            const auto& b = g.nodes[byY[k]];
            if (a.x < b.x + b.w + 5 && b.x < a.x + a.w + 5) { fail("two blocks overlap", where); break; }
        }
    }
    for (const auto& l : g.lines) {
        if (l.x0 != l.x1 && l.y0 != l.y1) { fail("a slanted line", where); break; }
        const float x0 = std::min(l.x0, l.x1), x1 = std::max(l.x0, l.x1), y0 = std::min(l.y0, l.y1), y1 = std::max(l.y0, l.y1);
        auto it = std::lower_bound(byY.begin(), byY.end(), y0 - tallest - 1, [&](int n, float y) { return g.nodes[n].y < y; });
        for (; it != byY.end() && g.nodes[*it].y < y1; ++it) {
            const auto& n = g.nodes[*it];
            if (x1 > n.x + 0.5f && x0 < n.x + n.w - 0.5f && y1 > n.y + 0.5f && y0 < n.y + n.h - 0.5f) { fail("a line crosses a block", where); break; }
        }
    }
    std::map<std::pair<int, int>, int> id[3];
    std::vector<int> parent;
    auto find = [&](int a) { while (parent[a] != a) a = parent[a] = parent[parent[a]]; return a; };
    auto point = [&](int k, float x, float y) {
        auto [it, fresh] = id[k].try_emplace({(int)std::lround(x * 2), (int)std::lround(y * 2)}, (int)parent.size());
        if (fresh) parent.push_back(it->second);
        return it->second;
    };
    for (const auto& l : g.lines) { const int a = point(l.kind, l.x0, l.y0), b = point(l.kind, l.x1, l.y1); parent[find(a)] = find(b); }
    std::map<int, std::vector<std::pair<int, int>>> onRow[3];
    for (int k = 0; k < 3; ++k) for (auto& [p, i] : id[k]) onRow[k][p.second].push_back({p.first, find(i)});
    for (const auto& e : g.edges) {
        const auto& a = g.nodes[e.from]; const auto& b = g.nodes[e.to];
        std::vector<int> outs;
        for (auto& [x, grp] : onRow[e.kind][(int)std::lround((a.y + a.h) * 2)]) if (x >= a.x * 2 - 1 && x <= (a.x + a.w) * 2 + 1) outs.push_back(grp);
        bool ok = false;
        for (const auto& r : g.arrows)
            if (r.kind == e.kind && r.y == b.y && r.x >= b.x && r.x <= b.x + b.w) {
                auto it = id[e.kind].find({(int)std::lround(r.x * 2), (int)std::lround(r.y * 2)});
                if (it != id[e.kind].end() && std::find(outs.begin(), outs.end(), find(it->second)) != outs.end()) { ok = true; break; }
            }
        if (!ok) { fail("a jump does not lead to its target", where); break; }
    }
}

int main(int argc, char** argv) {
    using clock = std::chrono::steady_clock;
    auto ms = [](clock::time_point t) { return std::chrono::duration<double, std::milli>(clock::now() - t).count(); };
    if (argc < 2) {
        std::mt19937 rng(3);
        auto roll = [&](int a, int b) { return a + (int)(rng() % (unsigned)(b - a + 1)); };
        for (int t = 0; t < 3000; ++t) {
            Graph g;
            const int n = roll(1, t % 50 ? 40 : 600);
            for (int i = 0; i < n; ++i) g.nodes.push_back({(float)roll(90, 420), (float)(30 + 18 * roll(1, 20))});
            for (int i = 0; i < n; ++i) {
                const int kind = roll(0, 9);
                auto to = [&] { return roll(0, 3) ? std::min(n - 1, i + roll(1, 4)) : roll(0, n - 1); };
                if (kind < 5) { g.edges.push_back({i, to(), Graph::Taken}); if (i + 1 < n) g.edges.push_back({i, i + 1, Graph::NotTaken}); }
                else if (kind < 8) g.edges.push_back({i, to(), Graph::Always});
                else if (kind == 8 && t % 3 == 0) for (int c = roll(2, 30); c--;) g.edges.push_back({i, roll(0, n - 1), Graph::Always});
            }
            char where[32];
            std::snprintf(where, sizeof where, "random %d", t);
            if (!g.layout()) fail("refused", where); else check(g, where);
        }
        std::printf("graph check: 3000 random graphs, %d bad\n", g_bad);
        return g_bad ? 1 : 0;
    }
    std::string err;
    auto img = velocity_dism::Image::load(argv[1], err);
    if (!img) { std::printf("%s\n", err.c_str()); return 1; }
    velocity_dism::analysis::Program prog(img.get());
    velocity_dism::ThreadPool pool;
    velocity_dism::analysis::Analyzer(prog, pool).run();
    std::vector<const velocity_dism::analysis::Function*> all, pick;
    for (auto& [va, f] : prog.functions()) all.push_back(&f);
    const size_t want = argc > 2 ? std::strtoull(argv[2], nullptr, 0) : 2000;
    for (size_t i = 0; i < std::min(want, all.size()); ++i) pick.push_back(all[i * all.size() / std::min(want, all.size())]);
    std::sort(all.begin(), all.end(), [](auto* a, auto* b) { return a->blocks.size() > b->blocks.size(); });
    pick.insert(pick.end(), all.begin(), all.begin() + std::min<size_t>(all.size(), 60));
    struct Row { double ms; size_t blocks; bool drawn; const velocity_dism::analysis::Function* fn; };
    std::vector<Row> rows(pick.size());
    std::vector<Graph> graphs(pick.size());
    pool.parallelFor(0, pick.size(), [&](size_t i) {
        const auto& f = *pick[i];
        Graph& g = graphs[i];
        for (const auto& b : f.blocks) {
            g.nodes.push_back({130.0f + (float)(b.start % 23) * 12, 34.0f + 18 * (float)b.insnCount});
            for (velocity_dism::VA s : b.succs) if (auto it = f.blockAt.find(s); it != f.blockAt.end())
                g.edges.push_back({(int)(&b - f.blocks.data()), (int)it->second, b.term != velocity_dism::disasm::FlowKind::CondJump ? Graph::Always : s == b.end ? Graph::NotTaken : Graph::Taken});
        }
        const auto t = clock::now();
        const bool ok = g.layout();
        rows[i] = {ms(t), f.blocks.size(), ok, &f};
    });
    size_t refused = 0;
    for (size_t i = 0; i < pick.size(); ++i) {
        char where[32];
        std::snprintf(where, sizeof where, "0x%llX", (unsigned long long)pick[i]->entry);
        if (rows[i].drawn) check(graphs[i], where); else ++refused;
    }
    std::sort(rows.begin(), rows.end(), [](auto& a, auto& b) { return a.ms > b.ms; });
    std::printf("graph check: %zu functions, %d bad, %zu too large\n", pick.size(), g_bad, refused);
    for (size_t i = 0; i < rows.size() && i < 6; ++i) std::printf("  slowest 0x%llX %8.1f ms, %zu blocks%s\n", (unsigned long long)rows[i].fn->entry, rows[i].ms, rows[i].blocks, rows[i].drawn ? "" : " (too large)");
    return g_bad ? 1 : 0;
}
