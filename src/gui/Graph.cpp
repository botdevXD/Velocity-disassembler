#include "gui/Graph.h"
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <map>
#include <unordered_map>

namespace velocity_dism::gui {

namespace {

constexpr float kGap = 28, kLaneGap = 10, kPad = 20, kTrack = 9;
constexpr size_t kMaxNodes = 12000, kMaxItems = 600000;

struct Item {
    int   node = -1;
    int   rank = 0;
    float w = 0, x = 0;
    std::vector<int> up, down;
    int   beside = -1;
    Graph::Kind kind = Graph::Always;
};

struct Link {
    float xa, xb;
    bool  topA, topB;
    Graph::Kind kind;
    int   track = -1;
};

float distance(const Item& a, const Item& b) { return (a.w + b.w) / 2 + (a.node < 0 && b.node < 0 ? kLaneGap : kGap); }

void settle(std::vector<Item>& items, const std::vector<int>& row, const std::vector<float>& want, const std::vector<float>& weight) {
    struct Pool { double sum, weight; size_t n; double at() const { return sum / weight; } };
    std::vector<Pool>  pools;
    std::vector<double> shift(row.size());
    for (size_t i = 0; i < row.size(); ++i) {
        const Item& it = items[row[i]];
        if (i) {
            const Item& prev = items[row[i - 1]];
            shift[i] = shift[i - 1] + distance(prev, it);
        }
        pools.push_back({(want[i] - shift[i]) * weight[i], weight[i], 1});
        while (pools.size() > 1 && pools[pools.size() - 2].at() > pools.back().at()) {
            const Pool b = pools.back();
            pools.pop_back();
            pools.back().sum += b.sum;
            pools.back().weight += b.weight;
            pools.back().n += b.n;
        }
    }
    size_t i = 0;
    for (const Pool& p : pools)
        for (size_t k = 0; k < p.n; ++k, ++i) items[row[i]].x = (float)(p.at() + shift[i]);
}

int assignTracks(std::vector<Link*>& links) {
    std::unordered_map<int, std::vector<int>> lower;
    auto key = [](float x) { return (int)std::lround(x / 2); };
    for (size_t i = 0; i < links.size(); ++i) {
        if (!links[i]->topA) lower[key(links[i]->xa)].push_back((int)i);
        if (!links[i]->topB) lower[key(links[i]->xb)].push_back((int)i);
    }
    std::vector<std::vector<int>> after(links.size());
    std::vector<int> need(links.size(), 0), start(links.size(), 0);
    for (size_t i = 0; i < links.size(); ++i)
        for (int end = 0; end < 2; ++end) {
            if (!(end ? links[i]->topB : links[i]->topA)) continue;
            auto it = lower.find(key(end ? links[i]->xb : links[i]->xa));
            if (it == lower.end() || it->second.size() > 64) continue;
            for (int j : it->second) if (j != (int)i) { after[i].push_back(j); ++need[j]; }
        }
    std::vector<int> order(links.size()), todo;
    for (size_t i = 0; i < order.size(); ++i) order[i] = (int)i;
    std::sort(order.begin(), order.end(), [&](int a, int b) {
        const float la = std::fabs(links[a]->xa - links[a]->xb), lb = std::fabs(links[b]->xa - links[b]->xb);
        return la != lb ? la < lb : a < b;
    });
    std::vector<std::map<float, float>> used;
    std::vector<char> done(links.size(), 0);
    auto place = [&](int i) {
        const float a = std::min(links[i]->xa, links[i]->xb) - 4, b = std::max(links[i]->xa, links[i]->xb) + 4;
        int t = start[i];
        for (;; ++t) {
            if (t >= (int)used.size()) used.emplace_back();
            auto it = used[t].upper_bound(b);
            if (it == used[t].begin() || std::prev(it)->second < a) break;
        }
        used[t][a] = b;
        links[i]->track = t;
        done[i] = 1;
        for (int j : after[i]) {
            start[j] = std::max(start[j], t + 1);
            if (--need[j] == 0 && !done[j]) todo.push_back(j);
        }
    };
    for (int i : order) if (!need[i]) todo.push_back(i);
    for (size_t k = 0;; ) {
        for (; k < todo.size(); ++k) if (!done[todo[k]]) place(todo[k]);
        auto rest = std::find_if(order.begin(), order.end(), [&](int i) { return !done[i]; });
        if (rest == order.end()) break;
        order.erase(order.begin(), rest);
        todo.push_back(order.front());
    }
    return (int)used.size();
}

}

bool Graph::layout() {
    lines.clear();
    arrows.clear();
    w = h = 0;
    const int n = (int)nodes.size();
    if (!n) return true;
    if (nodes.size() > kMaxNodes) return false;

    std::vector<std::vector<int>> out(n);
    for (size_t e = 0; e < edges.size(); ++e) out[edges[e].from].push_back((int)e);
    std::vector<char> state(n, 0), back(edges.size(), 0);
    std::vector<int>  post;
    for (int root = 0; root < n; ++root) {
        if (state[root]) continue;
        std::vector<std::pair<int, size_t>> stack{{root, 0}};
        state[root] = 1;
        while (!stack.empty()) {
            const int u = stack.back().first;
            if (stack.back().second == out[u].size()) { state[u] = 2; post.push_back(u); stack.pop_back(); continue; }
            const int e = out[u][stack.back().second++], v = edges[e].to;
            if (state[v] == 1) back[e] = 1;
            else if (!state[v]) { state[v] = 1; stack.push_back({v, 0}); }
        }
    }
    std::vector<int> rank(n, 0);
    int ranks = 1;
    for (auto u = post.rbegin(); u != post.rend(); ++u) {
        ranks = std::max(ranks, rank[*u] + 1);
        for (int e : out[*u]) if (!back[e]) rank[edges[e].to] = std::max(rank[edges[e].to], rank[*u] + 1);
    }

    std::vector<Item> items(n);
    std::vector<std::vector<int>> rows(ranks);
    std::vector<int> seen(n, 0);
    for (auto u = post.rbegin(); u != post.rend(); ++u) {
        items[*u].node = *u;
        items[*u].rank = rank[*u];
        items[*u].w = nodes[*u].w;
        rows[rank[*u]].push_back(*u);
    }
    std::map<std::pair<int, int>, std::map<int, int>> lanes;
    auto lane = [&](const Edge& e, bool up, int r) {
        auto& l = lanes[{e.to, e.kind * 2 + up}];
        auto [it, fresh] = l.try_emplace(r, (int)items.size());
        if (fresh) {
            Item d;
            d.rank = r;
            d.w = 2;
            d.kind = e.kind;
            items.push_back(d);
            rows[r].push_back(it->second);
        }
        return std::make_pair(it->second, fresh);
    };
    auto join = [&](int a, int b) {
        auto& d = items[a].down;
        if (std::find(d.begin(), d.end(), b) != d.end()) return;
        d.push_back(b);
        items[b].up.push_back(a);
    };
    struct Path { int first = -1, last = -1; };
    std::vector<Path> path(edges.size());
    for (size_t i = 0; i < edges.size(); ++i) {
        const Edge& e = edges[i];
        const int ru = rank[e.from], rv = rank[e.to];
        if (!back[i]) {
            int prev = e.from;
            for (int r = ru + 1; r < rv; ++r) {
                const auto [id, fresh] = lane(e, false, r);
                join(prev, id);
                if (path[i].first < 0) path[i].first = id;
                path[i].last = prev = id;
                if (!fresh) { path[i].last = lanes[{e.to, e.kind * 2}].rbegin()->second; prev = -1; break; }
                if (items.size() > kMaxItems) return false;
            }
            if (prev >= 0) join(prev, e.to);
        } else {
            for (int r = ru; r >= rv; --r) {
                const auto [id, fresh] = lane(e, true, r);
                if (r < ru) join(id, path[i].last);
                if (fresh && r == ru) items[id].beside = e.from;
                if (fresh && r == rv && rv < ru) items[id].beside = e.to;
                if (path[i].first < 0) path[i].first = id;
                path[i].last = id;
                if (!fresh) { path[i].last = lanes[{e.to, e.kind * 2 + 1}].begin()->second; break; }
                if (items.size() > kMaxItems) return false;
            }
        }
    }

    std::vector<int> pos(items.size());
    auto number = [&](const std::vector<int>& row) { for (size_t i = 0; i < row.size(); ++i) pos[row[i]] = (int)i; };
    for (auto& r : rows) number(r);
    auto crossings = [&] {
        size_t total = 0;
        std::vector<int> ends, tree;
        for (int r = 0; r + 1 < ranks; ++r) {
            ends.clear();
            for (int a : rows[r]) {
                const size_t from = ends.size();
                for (int b : items[a].down) ends.push_back(pos[b]);
                std::sort(ends.begin() + from, ends.end());
            }
            tree.assign(rows[r + 1].size() + 1, 0);
            for (size_t i = ends.size(); i--;) {
                for (int k = ends[i]; k > 0; k -= k & -k) total += tree[k];
                for (int k = ends[i] + 1; k < (int)tree.size(); k += k & -k) ++tree[k];
            }
        }
        return total;
    };
    const int sweeps = items.size() < 3000 ? 24 : items.size() < 30000 ? 10 : 4;
    std::vector<std::vector<int>> best = rows;
    size_t fewest = crossings();
    std::vector<float> key(items.size());
    for (int s = 0; s < sweeps && fewest; ++s) {
        const bool down = s % 2 == 0;
        for (int k = 1; k < ranks; ++k) {
            auto& row = rows[down ? k : ranks - 1 - k];
            for (int id : row) {
                const auto& near = down ? items[id].up : items[id].down;
                float sum = 0;
                for (int o : near) sum += pos[o] / (float)rows[items[o].rank].size();
                const int by = items[id].beside;
                key[id] = near.empty() ? (by >= 0 ? pos[by] + 0.5f : (float)pos[id]) / (float)row.size() : sum / near.size();
            }
            std::stable_sort(row.begin(), row.end(), [&](int a, int b) { return key[a] < key[b]; });
            number(row);
        }
        if (const size_t c = crossings(); c < fewest) { fewest = c; best = rows; }
    }
    rows = std::move(best);
    for (auto& r : rows) number(r);

    for (auto& row : rows) {
        float x = 0;
        for (int id : row) { items[id].x = x + items[id].w / 2; x += items[id].w + kGap; }
    }
    std::vector<float> want, weight;
    const int passes = items.size() < 30000 ? 16 : 6;
    for (int p = 0; p < passes; ++p) {
        const bool last = p + 2 >= passes, down = p % 2 == 0;
        for (int k = 0; k < ranks; ++k) {
            const auto& row = rows[down ? k : ranks - 1 - k];
            want.clear();
            weight.clear();
            for (int id : row) {
                const Item& it = items[id];
                double sum = 0;
                size_t cnt = 0;
                auto add = [&](const std::vector<int>& v) { for (int o : v) { sum += items[o].x; ++cnt; } };
                if (down || last) add(it.up);
                if (!down || last) add(it.down);
                if (it.beside >= 0) {
                    const Item& b = items[it.beside];
                    sum += b.x + (pos[id] > pos[it.beside] ? 1 : -1) * (b.w / 2 + kGap);
                    ++cnt;
                }
                want.push_back(cnt ? (float)(sum / cnt) : it.x);
                weight.push_back(!cnt ? 0.2f : it.node < 0 ? 8.0f : 1.0f);
            }
            settle(items, row, want, weight);
        }
    }

    std::vector<int> chain;
    for (int pass = 0; pass < 3; ++pass)
        for (size_t first = (size_t)n; first < items.size(); ++first) {
            const auto isLane = [&](int o) { return items[o].node < 0; };
            if (std::any_of(items[first].up.begin(), items[first].up.end(), isLane)) continue;
            chain.assign(1, (int)first);
            for (;;) {
                const auto& d = items[chain.back()].down;
                const auto next = std::find_if(d.begin(), d.end(), isLane);
                if (next == d.end()) break;
                chain.push_back(*next);
            }
            for (size_t i = 0; i < chain.size();) {
                float lo = -1e30f, hi = 1e30f, sum = 0;
                size_t end = i;
                for (; end < chain.size(); ++end) {
                    const Item& it = items[chain[end]];
                    const auto& row = rows[it.rank];
                    const size_t at = (size_t)pos[chain[end]];
                    const float l = at ? items[row[at - 1]].x + distance(items[row[at - 1]], it) : -1e30f;
                    const float r = at + 1 < row.size() ? items[row[at + 1]].x - distance(it, items[row[at + 1]]) : 1e30f;
                    if (end > i && std::max(lo, l) > std::min(hi, r)) break;
                    lo = std::max(lo, l);
                    hi = std::min(hi, r);
                    sum += it.x;
                }
                const float x = hi < lo ? items[chain[i]].x : std::clamp(sum / (end - i), lo, hi);
                for (; i < end; ++i) items[chain[i]].x = x;
            }
        }

    std::vector<std::vector<std::pair<float, int>>> outs(n), ins(n);
    for (size_t i = 0; i < edges.size(); ++i) {
        const Edge& e = edges[i];
        outs[e.from].push_back({path[i].first >= 0 ? items[path[i].first].x : items[e.to].x, (int)i});
        ins[e.to].push_back({path[i].last >= 0 ? items[path[i].last].x : items[e.from].x, (int)i});
    }
    std::vector<float> xOut(edges.size()), xIn(edges.size());
    auto spread = [&](std::vector<std::pair<float, int>>& v, const Item& it, std::vector<float>& x, bool in) {
        std::stable_sort(v.begin(), v.end(), [&](auto& a, auto& b) {
            return a.first != b.first ? a.first < b.first : in && path[a.second].last < path[b.second].last;
        });
        size_t slots = 0;
        std::vector<size_t> slot(v.size());
        for (size_t i = 0; i < v.size(); ++i) {
            const bool same = in && i && path[v[i].second].last >= 0 && path[v[i].second].last == path[v[i - 1].second].last;
            slot[i] = same ? slots - 1 : slots++;
        }
        const float step = std::min(it.w / (slots + 1), slots == 2 ? it.w / 4 : 60.0f);
        for (size_t i = 0; i < v.size(); ++i) x[v[i].second] = std::round(it.x + ((float)slot[i] - (slots - 1) / 2.0f) * step);
    };
    for (Item& it : items) it.x = std::round(it.x);
    for (int u = 0; u < n; ++u) { spread(outs[u], items[u], xOut, false); spread(ins[u], items[u], xIn, true); }

    auto snap = [&](std::vector<std::pair<float, int>>& v, const Item& it, std::vector<float>& x, int e, float to) {
        const float d = std::fabs(x[e] - to);
        if (d < 0.5f || d > 12 || to < it.x - it.w / 2 + 6 || to > it.x + it.w / 2 - 6) return;
        for (const auto& [far, o] : v) if (o != e && x[o] != x[e] && std::fabs(x[o] - to) < 10) return;
        const float old = x[e];
        for (const auto& [far, o] : v) if (x[o] == old) x[o] = to;
    };
    for (size_t i = 0; i < edges.size(); ++i) {
        const int u = edges[i].from, v = edges[i].to;
        if (path[i].first >= 0) {
            if (!back[i]) snap(outs[u], items[u], xOut, (int)i, items[path[i].first].x);
            snap(ins[v], items[v], xIn, (int)i, items[path[i].last].x);
        } else snap(ins[v], items[v], xIn, (int)i, xOut[i]);
    }

    std::vector<std::vector<Link>> links(ranks + 1);
    struct End { int channel; float x; Kind kind; };
    std::map<std::pair<int, int>, char> known;
    auto link = [&](int channel, float xa, bool topA, float xb, bool topB, Kind kind) { links[channel].push_back({xa, xb, topA, topB, kind}); };
    for (size_t i = 0; i < edges.size(); ++i) {
        const Edge& e = edges[i];
        const int ru = rank[e.from], rv = rank[e.to], a = path[i].first, b = path[i].last;
        if (!back[i]) {
            if (a < 0) { link(rv, xOut[i], true, xIn[i], false, e.kind); continue; }
            link(ru + 1, xOut[i], true, items[a].x, false, e.kind);
            if (!known[{b, ~e.to}]++) link(rv, items[b].x, true, xIn[i], false, e.kind);
        } else {
            link(ru + 1, xOut[i], true, items[a].x, true, e.kind);
            if (!known[{b, ~e.to}]++) link(rv, items[b].x, false, xIn[i], false, e.kind);
        }
    }
    for (size_t id = (size_t)n; id < items.size(); ++id)
        for (int o : items[id].down)
            if (items[o].node < 0) link(items[o].rank, items[id].x, true, items[o].x, false, items[id].kind);

    std::vector<float> rowTop(ranks), rowBottom(ranks), chTop(ranks + 1), chBottom(ranks + 1);
    float y = 0;
    for (int c = 0; c <= ranks; ++c) {
        std::vector<Link*> bent;
        for (Link& l : links[c]) if (l.topA == l.topB || std::fabs(l.xa - l.xb) > 0.5f) bent.push_back(&l);
        const int tracks = bent.empty() ? 0 : assignTracks(bent);
        chTop[c] = y;
        const bool edgeOnly = (c == 0 || c == ranks) && links[c].empty();
        y += edgeOnly ? 0 : kPad * 2 + tracks * kTrack;
        chBottom[c] = y;
        if (c == ranks) break;
        rowTop[c] = y;
        float tall = 0;
        for (int id : rows[c]) if (items[id].node >= 0) tall = std::max(tall, nodes[items[id].node].h);
        y += tall;
        rowBottom[c] = y;
    }
    h = y;
    for (int u = 0; u < n; ++u) {
        nodes[u].x = std::round(items[u].x - nodes[u].w / 2);
        nodes[u].y = rowTop[rank[u]];
    }

    auto add = [&](float x0, float y0, float x1, float y1, Kind k) { if (x0 != x1 || y0 != y1) lines.push_back({x0, y0, x1, y1, k}); };
    for (int c = 0; c <= ranks; ++c)
        for (const Link& l : links[c]) {
            const float ya = l.topA ? chTop[c] : chBottom[c], yb = l.topB ? chTop[c] : chBottom[c];
            if (l.track < 0) { add(l.xa, ya, l.xa, yb, l.kind); continue; }
            const float t = chTop[c] + kPad + (l.track + 0.5f) * kTrack;
            add(l.xa, ya, l.xa, t, l.kind);
            add(l.xa, t, l.xb, t, l.kind);
            add(l.xb, t, l.xb, yb, l.kind);
        }
    for (size_t id = (size_t)n; id < items.size(); ++id) add(items[id].x, rowTop[items[id].rank], items[id].x, rowBottom[items[id].rank], items[id].kind);
    for (size_t i = 0; i < edges.size(); ++i) {
        const Edge& e = edges[i];
        add(xOut[i], nodes[e.from].y + nodes[e.from].h, xOut[i], rowBottom[rank[e.from]], e.kind);
        if (arrows.empty() || arrows.back().x != xIn[i] || arrows.back().y != nodes[e.to].y) arrows.push_back({xIn[i], nodes[e.to].y, e.kind});
    }

    float x0 = 1e30f, x1 = -1e30f;
    for (const Node& b : nodes) { x0 = std::min(x0, b.x); x1 = std::max(x1, b.x + b.w); }
    for (const Line& l : lines) { x0 = std::min({x0, l.x0, l.x1}); x1 = std::max({x1, l.x0, l.x1}); }
    for (Node& b : nodes) b.x -= x0;
    for (Line& l : lines) { l.x0 -= x0; l.x1 -= x0; }
    for (Arrow& a : arrows) a.x -= x0;
    w = x1 - x0;
    return true;
}

}
