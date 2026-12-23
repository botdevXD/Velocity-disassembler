#include "core/Failure.h"
#include "gui/App.h"
#include <algorithm>
#include <chrono>
#include <future>

namespace velocity_dism::gui {

using analysis::Query;
using Kind = Query::Kind;
using Hit  = analysis::Search::Hit;

static constexpr size_t kMostHits = 500000;

static const char* kindName(Kind k) {
    switch (k) {
        case Kind::Code:       return "code";
        case Kind::Data:       return "data";
        case Kind::Explored:   return "explored bytes";
        case Kind::Unexplored: return "unexplored bytes";
        case Kind::NoFunction: return "code outside functions";
        default:               return "";
    }
}

static std::string titleOf(const Query& q) {
    std::string s;
    if (q.kind == Kind::Text) s = q.regex ? "/" + q.text + "/" : "\"" + q.text + "\"";
    else if (q.kind == Kind::Bytes) s = bytesText(q);
    else if (q.kind == Kind::Value) {
        char b[32];
        const bool minus = (i64)q.value < 0 && (i64)q.value > -0x100000000ll;
        std::snprintf(b, sizeof b, "%s0x%llX", minus ? "-" : "", (unsigned long long)(minus ? 0 - q.value : q.value));
        s = b;
    } else s = kindName(q.kind);
    return s.size() > 60 ? s.substr(0, 57) + "..." : s;
}

static bool wraps(Kind k) { return k == Kind::Text || k == Kind::Value || k == Kind::Bytes; }

static std::pair<int, int> matchIn(const Query& q, const analysis::TextMatcher* text, const std::string& row, bool pseudo) {
    if (text) {
        const std::string s = unmarked(row);
        try { if (const auto m = text->find(s, pseudo ? 0 : analysis::Listing::textFrom(s))) return *m; }
        catch (const std::regex_error&) {}
    } else if (q.kind == Kind::Value)
        for (const Literal& l : literals(row, true)) {
            const u64 v = l.from && row[(size_t)l.from - 1] == '-' ? 0 - l.value : l.value;
            for (int bits : {8, 16, 32, 64})
                if (analysis::sameValue(v, v, bits) && analysis::sameValue(q.value, v, bits)) return {l.column, l.column + l.to - l.from};
        }
    return {0, 0};
}

std::pair<int, int> matchIn(const App::Results& r, const std::string& row) { return matchIn(r.query, r.text ? &*r.text : nullptr, row, r.pseudo); }

std::string highlighted() {
    const int mode = g.panes[g.pane];
    return mode == kDecompiler ? g.pseudoView.mark() : mode == kGraph ? g.graph.mark() : g.disasmView.mark();
}

void lockHighlight(int slot) {
    const std::string word = highlighted();
    const int had = lit.find(word);
    if (slot < 0) slot = had >= 0 ? had : (int)(std::find(lit.words.begin(), lit.words.end(), "") - lit.words.begin());
    if (slot >= 8) { g.status = "All eight colours are in use"; return; }
    std::string& at = lit.words[slot];
    if (had == slot || (word.empty() && !at.empty())) { g.status = shortWord(at) + " is unlocked"; at.clear(); return; }
    if (word.empty()) { g.status = "Click a word first"; return; }
    if (had >= 0) lit.words[had].clear();
    at = word;
    g.status = shortWord(word) + " stays highlighted";
}

namespace {
struct Job {
    Query                      query;
    bool                       all = false, up = false, wrapped = false;
    analysis::Search::Progress progress;
    std::optional<Hit>         hit;
    std::vector<Hit>           hits;
    std::future<void>          result;
};
}
static std::unique_ptr<Job> g_job;
static Hit                  g_bytesHit{-1};

static Hit startOf(const Query& q, bool up) {
    Hit at{g.disasmView.caretRow()};
    const auto va = cursor();
    if (!va) return at;
    if (g.panes[g.pane] == kGraph || !(g.panes[g.pane] == kLinear || std::count(g.panes.begin(), g.panes.end(), (int)kLinear)))
        at.row = g.listing->itemRow(*va);
    at.rva = (u32)g.image->vaToRVA(*va);
    if (q.kind != Kind::Bytes) return at;
    if (g_bytesHit.row == at.row) return g_bytesHit;
    const auto i = g.listing->info(at.row);
    if (!up && !i.insn && !i.item && at.rva) --at.rva;
    return at;
}

static void showResults(App::Results r, size_t n, bool more, bool stopped) {
    r.title = more ? "The first " : "";
    r.title += counted(n) + (n == 1 ? " result for " : " results for ") + titleOf(r.query);
    if (r.pseudo) r.title += " in the pseudocode of " + g.program->nameForVA(g.image->rvaToVA(r.fn));
    if (stopped) r.title += ", stopped early";
    if (r.query.kind == Kind::Text) r.text.emplace(r.query);
    g.status = r.title;
    g.results = std::move(r);
    g.resultsList = {};
    g.resultsList.cursor = 0;
    g.resultsList.grab = g.focusResults = true;
}

static void goTo(const Query& q, const Hit& h, const analysis::TextMatcher* text) {
    const std::string marked = listingRow(h.row), row = unmarked(marked);
    const auto [from, to] = matchIn(q, text, marked, false);
    g_bytesHit = q.kind == Kind::Bytes ? h : Hit{-1};
    jumpToRow(h.row, from, to);
    const std::string word = row.substr((size_t)from, (size_t)(to - from));
    if (q.kind != Kind::Text || word.empty() || word.find(' ') != std::string::npos || !wholeWord(row, from, to)) return;
    g.graph.setMark(word);
    g.disasmView.setMark(word);
}

static void take() {
    const std::unique_ptr<Job> j = std::move(g_job);
    try { j->result.get(); }
    catch (const std::regex_error&) { g.status = "Search stopped: the expression is too complex for some of the text"; return; }
    catch (const std::exception& e) { g.status = "Search stopped: " + failureText(e); return; }
    const bool  stopped = j->progress.stop.load();
    const Query& q = j->query;
    if (j->all && !j->hits.empty()) {
        App::Results r;
        const bool more = j->hits.size() > kMostHits;
        if (more) j->hits.resize(kMostHits);
        r.query = q;
        r.hits = std::move(j->hits);
        const size_t n = r.hits.size();
        showResults(std::move(r), n, more, stopped);
        return;
    }
    if (stopped) { g.status = "Search cancelled"; return; }
    if (!j->hit) {
        g.status = wraps(q.kind) || j->all ? titleOf(q) + " was not found" : std::string("No more ") + kindName(q.kind) + (j->up ? " above" : " below");
        return;
    }
    const VA va = g.image->rvaToVA(j->hit->rva);
    std::optional<analysis::TextMatcher> text;
    if (q.kind == Kind::Text) text.emplace(q);
    goTo(q, *j->hit, text ? &*text : nullptr);
    g.focusPane = (int)g.pane;
    std::string what = titleOf(q);
    what[0] = (char)std::toupper((unsigned char)what[0]);
    g.status = what + " at " + g.program->where(va) + (j->wrapped ? j->up ? ", continued from the end" : ", continued from the start" : "");
}

static void run(const Query& q, bool all, bool up) {
    if (!g.program || !g.listing || g.analyzing.load() || g_job) return;
    g_job = std::make_unique<Job>();
    Job* j = g_job.get();
    j->query = q;
    j->all = all;
    j->up = up;
    const auto work = [j, at = startOf(q, up)] {
        analysis::Search s(*g.program, *g.listing, *g.pool);
        if (!g.asmNumbers.empty()) s.setRows(listingRow);
        if (j->all) j->hits = s.all(j->query, kMostHits + 1, j->progress);
        else j->hit = s.next(j->query, at, j->up, j->progress, j->wrapped);
    };
    try {
        j->result = std::async(std::launch::async, work);
    } catch (const std::exception& e) {
        g.status = "Search stopped: " + failureText(e);
        g_job.reset();
        return;
    }
    if (j->result.wait_for(std::chrono::milliseconds(80)) == std::future_status::ready) take();
}

float searchProgress() {
    if (!g_job) return -1;
    if (g_job->result.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return g_job->progress.done.load();
    take();
    return -1;
}

void cancelSearch() { if (g_job) g_job->progress.stop.store(true); }

void stopSearch() {
    cancelSearch();
    g_job.reset();
    g_bytesHit = Hit{-1};
}

bool inPseudocode() { return g.panes[g.pane] == kDecompiler && !g.pseudocode.empty(); }

static void searchPseudocode(const Query& q, bool all, bool up) {
    const analysis::TextMatcher text(q);
    const i64 rows = pseudocodeRows(), at = g.pseudoView.caretRow();
    const RVA fn = g.image->vaToRVA(g.selectedFuncVA);
    try {
        if (all) {
            App::Results r;
            for (i64 k = 0; k < rows; ++k)
                if (std::string line = pseudocodeRow(k); text.find(unmarked(line))) { r.hits.push_back({k}); r.lines.push_back(std::move(line)); }
            r.query = q;
            r.pseudo = true;
            r.fn = fn;
            const size_t n = r.hits.size();
            if (n) { showResults(std::move(r), n, false, false); return; }
        } else for (i64 k = 1; k <= rows; ++k) {
            const i64 r = (up ? at - k + rows : at + k) % rows;
            const std::string line = unmarked(pseudocodeRow(r));
            const auto m = text.find(line);
            if (!m) continue;
            jumpToLine(fn, r, m->first, m->second);
            if (wholeWord(line, m->first, m->second)) g.pseudoView.setMark(line.substr(m->first, m->second - m->first));
            g.focusPane = (int)g.pane;
            g.status = titleOf(q) + " in line " + std::to_string(r + 1) + ((up ? r >= at : r <= at) ? up ? ", continued from the end" : ", continued from the start" : "");
            return;
        }
        g.status = titleOf(q) + " is not in this function";
    } catch (const std::regex_error&) { g.status = "Search stopped: the expression is too complex for some of the text"; }
}

static void remember(const Query& q) {
    if (q.kind == Kind::Text) g.findText = q;
    if (q.kind == Kind::Value) g.findValue = q;
    if (q.kind == Kind::Bytes) g.findBytes = q;
}

void findNext(const Query& q, bool up) {
    remember(q);
    if (q.kind == Kind::Text && inPseudocode()) searchPseudocode(q, false, up);
    else run(q, false, up);
}

void findAll(const Query& q) {
    remember(q);
    if (q.kind == Kind::Text && inPseudocode()) searchPseudocode(q, true, false);
    else run(q, true, false);
}

void findNext(Kind kind) {
    const auto again = [](const std::optional<Query>& last, bool& open) { if (last) findNext(Query(*last), g.searchUp); else open = true; };
    if (kind == Kind::Text) again(g.findText, g.openText);
    else if (kind == Kind::Value) again(g.findValue, g.openValue);
    else if (kind == Kind::Bytes) again(g.findBytes, g.openBytes);
    else { Query q; q.kind = kind; run(q, false, g.searchUp); }
}

void findHighlight(bool up) {
    Query q;
    q.kind = Kind::Text;
    q.text = unmarked(highlighted());
    q.matchCase = q.wholeWord = true;
    if (q.text.empty()) { g.status = "Click a word first"; return; }
    if (inPseudocode()) searchPseudocode(q, false, up);
    else run(q, false, up);
}

void findRegister(bool definition) {
    if (!g.program || !g.listing) return;
    const std::string name = highlighted();
    const ZydisRegister reg = analysis::registerNamed(name);
    if (reg == ZYDIS_REGISTER_NONE || g.panes[g.pane] == kDecompiler) { g.status = "Click a register in the disassembly first"; return; }
    const auto at = cursor();
    const analysis::Function* fn = nullptr;
    if (at) {
        const auto has = [&](const analysis::Function* f) {
            if (!f) return false;
            const auto i = std::lower_bound(f->insns.begin(), f->insns.end(), *at, [](const auto& x, VA v) { return x.address < v; });
            return i != f->insns.end() && i->address == *at;
        };
        if (has(shownFunction())) fn = shownFunction();
        else if (has(g.program->functionContaining(*at))) fn = g.program->functionContaining(*at);
    }
    if (!fn) { g.status = "Registers can be followed inside a function only"; return; }

    const analysis::RegisterTrace t = analysis::traceRegister(*g.program, *fn, *at, reg, definition);
    if (t.at.empty()) {
        g.status = !definition ? name + " is not used again" : t.open ? name + " comes in with the call, nothing sets it before this" : "Nothing sets " + name + " before this";
        return;
    }
    const i64 row = g.listing->itemRow(t.at[0]);
    const std::string s = unmarked(listingRow(row));
    size_t from = 0, to = 0;
    for (size_t i = analysis::Listing::textFrom(s); i < s.size() && s[i] != ';'; ++i) {
        if (!isWord(s[i])) continue;
        size_t e = i;
        while (e < s.size() && isWord(s[e])) ++e;
        const ZydisRegister r = analysis::registerNamed(s.substr(i, e - i));
        if (r != ZYDIS_REGISTER_NONE && analysis::sameRegister(r, reg, g.image->is64())) { from = i; to = e; break; }
        i = e - 1;
    }
    jumpToRow(row, (int)from, (int)to);
    const std::string mark = to ? s.substr(from, to - from) : name;
    g.graph.setMark(mark);
    g.disasmView.setMark(mark);
    const auto info = g.listing->info(row);
    const bool call = info.insn && info.insn->isCall() && !to;
    g.status = name + (definition ? call ? " comes from the call at " : " is set at " : call ? " goes into the call at " : " is used at ") + g.program->where(t.at[0]);
    for (size_t i = 1; i < t.at.size() && i < 4; ++i) g.status += (i == 1 ? "; on other paths at " : ", ") + g.program->where(t.at[i]);
    if (t.at.size() > 4) g.status += " and " + std::to_string(t.at.size() - 4) + " more";
    if (definition && t.open) g.status += "; or it comes in with the call";
}

void searchKeys(bool typing) {
    if (!g.listing) return;
    const ImGuiIO& io = ImGui::GetIO();
    const auto pressed = [](ImGuiKey k) { return ImGui::IsKeyPressed(k, false); };
    const bool up = pressed(ImGuiKey_UpArrow), down = pressed(ImGuiKey_DownArrow);
    if (io.KeyAlt && !io.KeyCtrl) {
        if (!io.KeyShift) {
            if (pressed(ImGuiKey_T)) g.openText = true;
            if (pressed(ImGuiKey_I)) g.openValue = true;
            if (pressed(ImGuiKey_B)) g.openBytes = true;
        }
        if (typing) return;
        if (!io.KeyShift && pressed(ImGuiKey_C)) findNext(Kind::Code);
        else if (up || down) { if (io.KeyShift) findRegister(up); else findHighlight(up); }
        return;
    }
    if (typing || !io.KeyCtrl) return;
    if (io.KeyAlt) {
        for (int i = 0; i <= 8; ++i) if (pressed((ImGuiKey)(ImGuiKey_0 + i))) lockHighlight(i - 1);
        return;
    }
    if (pressed(ImGuiKey_U)) findNext(io.KeyShift ? Kind::Explored : Kind::Unexplored);
    if (io.KeyShift) return;
    if (pressed(ImGuiKey_D)) findNext(Kind::Data);
    if (pressed(ImGuiKey_T)) findNext(Kind::Text);
    if (pressed(ImGuiKey_I)) findNext(Kind::Value);
    if (pressed(ImGuiKey_B)) findNext(Kind::Bytes);
}

std::string resultWhere(size_t i) {
    const App::Results& r = *g.results;
    return r.pseudo ? "line " + std::to_string(r.hits[i].row + 1) : g.program->where(g.image->rvaToVA(r.hits[i].rva));
}

std::string resultText(size_t i) { return g.results->pseudo ? g.results->lines[i] : listingRow(g.results->hits[i].row); }

void openResult(size_t i) {
    const App::Results& r = *g.results;
    if (!r.pseudo) { goTo(r.query, r.hits[i], r.text ? &*r.text : nullptr); return; }
    const auto [from, to] = matchIn(r, r.lines[i]);
    jumpToLine(r.fn, r.hits[i].row, from, to);
}

void copyResults(size_t from, size_t to) {
    std::string all;
    for (size_t i = from; i < to; ++i) {
        const std::string s = unmarked(resultText(i));
        const size_t text = g.results->pseudo ? 0 : s.find_first_not_of(' ', analysis::Listing::textFrom(s));
        char at[32] = "";
        if (!g.results->pseudo) std::snprintf(at, sizeof at, "%llX\t", (unsigned long long)g.image->rvaToVA(g.results->hits[i].rva));
        all += at + resultWhere(i) + "\t" + (text == std::string::npos ? "" : s.substr(text)) + "\r\n";
    }
    ImGui::SetClipboardText(all.c_str());
    g.status = "Copied " + counted(to - from) + (to - from == 1 ? " result" : " results");
}

}
