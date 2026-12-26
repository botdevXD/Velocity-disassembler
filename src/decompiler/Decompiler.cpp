#include "decompiler/Decompiler.h"
#include "decompiler/Flow.h"
#include "decompiler/Printer.h"
#include "core/Names.h"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace velocity_dism::decomp {

bool validVariable(const std::string& s) {
    static const std::unordered_set<std::string> kTaken = {
        "auto", "bool", "break", "case", "char", "class", "const", "continue", "default", "delete", "do", "double", "else", "enum", "extern", "false", "float", "for", "goto",
        "if", "inline", "int", "long", "namespace", "new", "operator", "private", "protected", "public", "register", "restrict", "return", "short", "signed", "sizeof", "static",
        "struct", "switch", "template", "this", "throw", "true", "try", "catch", "typedef", "typename", "union", "unsigned", "using", "virtual", "void", "volatile", "while",
        "__int8", "__int16", "__int32", "__int64", "__int128", "__m128", "__m128d", "__m128i", "_BYTE", "_WORD", "_DWORD", "_QWORD", "_OWORD", "_BOOL8", "_UNKNOWN"};
    if (s.empty() || s.size() > 255 || std::isdigit((unsigned char)s[0])) return false;
    for (const char c : s) if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '_') return false;
    return !kTaken.count(s) && s.compare(0, 6, "LABEL_") != 0;
}

std::string variableProblem(const analysis::Program& prog, const std::vector<Variable>& all, const std::string& key, const std::string& name) {
    if (name.empty()) return {};
    for (const Variable& v : all) {
        if (v.key == key && (name == v.own || name == v.shown)) return {};
        if (v.key != key && v.shown == name) return name + " is another variable of this function";
    }
    if (!validVariable(name)) return "Use letters, digits and _, not starting with a digit, and no word C has a meaning for";
    if (const auto at = prog.resolveName(name)) {
        char buf[32];
        std::snprintf(buf, sizeof buf, "%llX", (unsigned long long)*at);
        return name + " is already used at " + buf;
    }
    return {};
}

static std::vector<const analysis::Function*> partsOf(const analysis::Program& prog, const analysis::Function& fn, bool unwinds) {
    std::vector<const analysis::Function*> parts{&fn};
    const Image& img = *prog.image();
    for (size_t i = 0; i < parts.size() && parts.size() < 2000; ++i) {
        const analysis::Guarded* g = prog.guardsOf(*parts[i]);
        analysis::Guarded more;
        if (unwinds) {
            VA end = parts[i]->entry;
            for (const auto& b : parts[i]->blocks) end = std::max(end, b.end);
            more = analysis::withCleanups(img, g, (u32)img.vaToRVA(parts[i]->entry), (u32)img.vaToRVA(end));
            g = &more;
        }
        if (g)
            for (const analysis::Guard& t : g->tries) {
                const analysis::Function* f = t.funclet && t.handler ? prog.function(img.rvaToVA(t.handler)) : nullptr;
                if (f && std::find(parts.begin(), parts.end(), f) == parts.end()) parts.push_back(f);
            }
    }
    return parts;
}

static std::vector<RVA> commentsIn(const analysis::Program& prog, const analysis::Function& fn, bool unwinds, bool one = false) {
    std::vector<RVA> out;
    const auto& all = prog.comments();
    if (all.empty()) return out;
    for (const analysis::Function* f : partsOf(prog, fn, unwinds))
        for (const analysis::BasicBlock& b : f->blocks) {
            const RVA to = prog.image()->vaToRVA(b.end);
            for (auto it = all.lower_bound(prog.image()->vaToRVA(b.start)); it != all.end() && it->first < to; ++it) {
                out.push_back(it->first);
                if (one) return out;
            }
        }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

static VA placeOf(const analysis::Function& fn, const Details& d, VA va, bool exact) {
    const auto& all = d.places;
    if (all.empty()) return 0;
    const auto it = std::lower_bound(all.begin(), all.end(), va, [](const auto& p, VA x) { return p.first < x; });
    if (it != all.end() && it->first == va) return va;
    if (exact) return 0;
    auto b = std::upper_bound(fn.blocks.begin(), fn.blocks.end(), va, [](VA v, const analysis::BasicBlock& x) { return v < x.start; });
    if (b == fn.blocks.begin() || va >= (--b)->end) return 0;
    if (it != all.end() && it->first < b->end) return it->first;
    if (it != all.begin() && std::prev(it)->first >= b->start) return std::prev(it)->first;
    return it != all.end() ? it->first : all.back().first;
}

i64 rowOf(const analysis::Function& fn, const Details& d, VA va, bool exact) {
    const VA at = placeOf(fn, d, va, exact);
    if (!at) return -1;
    return std::lower_bound(d.places.begin(), d.places.end(), at, [](const auto& p, VA x) { return p.first < x; })->second;
}

std::vector<u32> rowsOf(const analysis::Program& prog, const analysis::Function& fn, const Details& d, VA va) {
    std::vector<u32> out;
    if (!d.body) return out;
    const auto add = [&](u32 row) { if (std::find(out.begin(), out.end(), row) == out.end()) out.push_back(row); };
    if (va == fn.entry) {
        for (u32 r = d.body; r < d.starts.size(); ++r) if (d.rows[r] && d.starts[r] == va) add(r);
        if (out.empty()) add(d.head);
        return out;
    }
    const analysis::Function* in = &fn;
    const auto holds = [&](const analysis::Function& f) {
        const auto b = std::upper_bound(f.blocks.begin(), f.blocks.end(), va, [](VA v, const analysis::BasicBlock& x) { return v < x.start; });
        return b != f.blocks.begin() && va < std::prev(b)->end;
    };
    if (!holds(fn)) {
        const auto parts = partsOf(prog, fn, d.unwinds);
        const auto it = std::find_if(parts.begin(), parts.end(), [&](const analysis::Function* f) { return holds(*f); });
        if (it == parts.end()) return out;
        in = *it;
    }
    const VA at = placeOf(*in, d, va, false);
    if (!at) { if (in == &fn) add(d.head); return out; }
    for (auto it = std::lower_bound(d.places.begin(), d.places.end(), at, [](const auto& p, VA x) { return p.first < x; }); it != d.places.end() && it->first == at; ++it) add(it->second);
    return out;
}

static std::vector<int> dominators(const analysis::Function& fn) {
    const int n = (int)fn.blocks.size();
    std::vector<int> idom(n, -1), order, number(n, -1);
    const size_t top = fn.blockIndex(fn.entry);
    if (top == analysis::Function::kNoBlock) return idom;
    std::vector<std::pair<int, size_t>> stack{{(int)top, 0}};
    std::vector<char> seen(n, 0);
    seen[top] = 1;
    while (!stack.empty()) {
        auto& [b, k] = stack.back();
        if (k < fn.blocks[b].succs.size()) {
            const size_t to = fn.blockIndex(fn.blocks[b].succs[k++]);
            if (to != analysis::Function::kNoBlock && !seen[to]) { seen[to] = 1; stack.push_back({(int)to, 0}); }
            continue;
        }
        number[b] = (int)order.size();
        order.push_back(b);
        stack.pop_back();
    }
    std::vector<std::vector<int>> into(n);
    for (const int b : order) for (const VA s : fn.blocks[b].succs) if (const size_t to = fn.blockIndex(s); to != analysis::Function::kNoBlock) into[to].push_back(b);
    idom[top] = (int)top;
    for (bool again = true; again;) {
        again = false;
        for (size_t i = order.size(); i-- > 0;) {
            const int b = order[i];
            if (b == (int)top) continue;
            int d = -1;
            for (int p : into[b]) {
                if (idom[p] < 0) continue;
                if (d < 0) { d = p; continue; }
                while (p != d) { while (number[p] < number[d]) p = idom[p]; while (number[d] < number[p]) d = idom[d]; }
            }
            if (d != idom[b]) { idom[b] = d; again = true; }
        }
    }
    return idom;
}

namespace {
class Starts {
public:
    Starts(const analysis::Program& prog, const analysis::Function& fn, Details& d) : prog_(prog), fn_(fn), d_(d), decoder_(prog.image()->bitness()) {}

    void find(const std::vector<Printer::Main>& mains, const std::string& text) {
        d_.starts.assign(d_.rows.size(), 0);
        std::vector<std::pair<u32, VA>> byRow;
        for (const auto& [va, row] : d_.places) byRow.push_back({row, va});
        std::sort(byRow.begin(), byRow.end());
        byRow.erase(std::unique(byRow.begin(), byRow.end()), byRow.end());
        size_t m = 0;
        for (size_t i = 0, to; i < byRow.size(); i = to) {
            const u32 row = byRow[i].first;
            for (to = i; to < byRow.size() && byRow[to].first == row; ++to) {}
            while (m < mains.size() && mains[m].row < row) ++m;
            size_t end = m;
            while (end < mains.size() && mains[end].row == row) ++end;
            if (row < d_.starts.size()) d_.starts[row] = startOf(row, {byRow.begin() + i, byRow.begin() + to}, {mains.begin() + m, mains.begin() + end});
        }
        openers(text);
    }

private:
    struct Spot { const analysis::Function* fn = nullptr; int block = -1; VA va = 0; };

    const analysis::Program& prog_;
    const analysis::Function& fn_;
    Details& d_;
    disasm::Disassembler decoder_;
    std::unordered_map<const analysis::Function*, std::vector<int>> idoms_;

    Spot spot(VA va) {
        const auto in = [&](const analysis::Function& f) {
            const auto b = std::upper_bound(f.blocks.begin(), f.blocks.end(), va, [](VA v, const analysis::BasicBlock& x) { return v < x.start; });
            return b != f.blocks.begin() && va < std::prev(b)->end ? (int)(b - f.blocks.begin()) - 1 : -1;
        };
        if (const int b = in(fn_); b >= 0) return {&fn_, b, va};
        const analysis::Function* other = prog_.functionContaining(va);
        return other ? Spot{other, in(*other), va} : Spot{};
    }

    bool acts(const Spot& s) {
        const auto i = std::lower_bound(s.fn->insns.begin(), s.fn->insns.end(), s.va, [](const disasm::Instruction& x, VA v) { return x.address < v; });
        if (i == s.fn->insns.end() || i->address != s.va) return false;
        if (i->isCall()) return true;
        ZydisDecodedInstruction in;
        ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
        if (!decoder_.reDecode(*i, in, o)) return false;
        for (int k = 0; k < in.operand_count_visible; ++k)
            if (o[k].type == ZYDIS_OPERAND_TYPE_MEMORY && (o[k].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) return true;
        return false;
    }

    bool above(const Spot& a, const Spot& b) {
        if (a.fn != b.fn || a.block < 0 || b.block < 0) return false;
        if (a.block == b.block) return true;
        auto [it, fresh] = idoms_.try_emplace(a.fn);
        if (fresh) it->second = dominators(*a.fn);
        const auto& idom = it->second;
        for (int x = b.block; idom[x] >= 0 && idom[x] != x;) if ((x = idom[x]) == a.block) return true;
        return false;
    }

    size_t rowsAt(VA va) const {
        const auto [a, b] = std::equal_range(d_.places.begin(), d_.places.end(), std::pair<VA, u32>{va, 0}, [](const auto& x, const auto& y) { return x.first < y.first; });
        size_t n = 0;
        for (auto i = a; i != b; ++i) n += std::none_of(a, i, [&](const auto& p) { return p.second == i->second; });
        return n;
    }

    VA startOf(u32 row, const std::vector<std::pair<u32, VA>>& all, const std::vector<Printer::Main>& mains) {
        std::vector<Spot> own, acting;
        for (const auto& [r, va] : all) if (const Spot s = spot(va); s.block >= 0) { own.push_back(s); if (acts(s)) acting.push_back(s); }
        std::vector<Spot> firsts = acting;
        for (const auto& m : mains) {
            Spot at = spot(m.ea);
            if (at.block < 0) continue;
            if (m.ret && rowsAt(m.ea) > 1) {
                const Spot* best = nullptr;
                for (const Spot& s : own) if (s.va != m.ea && rowsAt(s.va) == 1 && (!best || above(*best, s))) best = &s;
                if (best) at = *best;
            }
            firsts.push_back(at);
        }
        if (firsts.empty()) return d_.rows[row];
        const auto top = [&](const std::vector<Spot>& of) -> const Spot* {
            for (const Spot& a : of) if (std::all_of(of.begin(), of.end(), [&](const Spot& b) { return above(a, b); })) return &a;
            return nullptr;
        };
        const Spot* lead = top(firsts);
        if (!lead && !acting.empty()) lead = top(acting);
        if (!lead) lead = &firsts[acting.size() < firsts.size() ? acting.size() : 0];
        Spot from = *lead;
        for (const Spot& s : firsts) if (s.fn == from.fn && s.block == from.block && s.va < from.va) from = s;
        const VA begin = from.fn->blocks[from.block].start;
        auto it = std::lower_bound(d_.places.begin(), d_.places.end(), from.va, [](const auto& p, VA x) { return p.first < x; });
        while (it != d_.places.begin()) {
            const VA before = std::prev(it)->first;
            if (before < begin) break;
            bool mine = false;
            while (it != d_.places.begin() && std::prev(it)->first == before) mine |= (--it)->second == row;
            if (!mine) break;
            from.va = before;
        }
        return from.va;
    }

    void openers(const std::string& text) {
        std::vector<size_t> lines{0};
        for (size_t i = 0; i < text.size(); ++i) if (text[i] == '\n') lines.push_back(i + 1);
        const auto opens = [&](u32 row) {
            if (row + 1 >= lines.size()) return false;
            const size_t at = text.find_first_not_of(' ', lines[row]);
            if (at == std::string::npos || at + 1 >= lines[row + 1]) return true;
            const std::string_view s = std::string_view(text).substr(at, lines[row + 1] - 1 - at);
            for (const char* w : {"{", "else", "do", "try", "__try", "__finally", "default:"}) if (s == w) return true;
            for (const char* w : {"case ", "LABEL_", "catch ", "__except"}) if (s.starts_with(w)) return true;
            return false;
        };
        for (u32 r = (u32)d_.starts.size(); r-- > d_.body;)
            if (!d_.starts[r] && r + 1 < d_.starts.size() && opens(r)) d_.starts[r] = d_.starts[r + 1];
    }
};
}

static VA spotOf(const analysis::Function& fn, const Details& d, u32 row, bool start = false) {
    const auto fits = [&](VA va) { return va && (start || va != fn.entry) && rowOf(fn, d, va, true) == row; };
    if (row < d.rows.size() && fits(d.rows[row])) return d.rows[row];
    if (row < d.rows.size() && d.rows[row]) for (const auto& [va, at] : d.places) if (at == row && fits(va)) return va;
    return 0;
}

bool notePlace(const analysis::Program& prog, const analysis::Function& fn, const Details& d, u32 row, Note& at) {
    at = {};
    at.row = row;
    if (!d.body || row >= d.rows.size()) return false;
    if (row == d.head) { at.va = fn.entry; return true; }
    for (const auto& [r, key] : d.declared) if (r == row) { at.key = key; return true; }
    if (row < d.body) return false;
    if ((at.va = spotOf(fn, d, row))) return true;
    const auto near = [&](u32 r) {
        const VA va = spotOf(fn, d, r, true);
        if (!va) return false;
        char b[64];
        std::snprintf(b, sizeof b, "line:%llX:%d", (unsigned long long)prog.image()->vaToRVA(va), (int)row - (int)r);
        at.key = b;
        return true;
    };
    for (u32 r = row; r < d.rows.size(); ++r) if (near(r)) return true;
    for (u32 r = row; r-- > d.body;) if (near(r)) return true;
    return false;
}

std::vector<Note> notesOf(const analysis::Program& prog, const analysis::Function& fn, const Details& d, const Tweaks& tweaks) {
    std::vector<Note> out;
    if (!d.body) return out;
    for (const RVA rva : commentsIn(prog, fn, tweaks.unwinds)) {
        const VA va = prog.image()->rvaToVA(rva);
        const i64 row = va == fn.entry ? (i64)d.head : rowOf(fn, d, va);
        if (row >= 0) out.push_back({(u32)row, va, {}, *prog.comment(va)});
    }
    for (const auto& [key, text] : tweaks.notes) {
        unsigned long long rva = 0;
        int by = 0;
        if (std::sscanf(key.c_str(), "line:%llx:%d", &rva, &by) == 2) {
            const i64 row = rowOf(fn, d, prog.image()->rvaToVA(rva), true);
            if (row >= 0 && row + by >= (i64)d.body && row + by < (i64)d.rows.size()) out.push_back({(u32)(row + by), 0, key, text});
            continue;
        }
        for (const auto& [row, own] : d.declared) if (own == key) out.push_back({row, 0, key, text});
    }
    std::stable_sort(out.begin(), out.end(), [](const Note& a, const Note& b) { return a.row < b.row; });
    return out;
}

std::string withNotes(const std::string& text, const std::vector<Note>& notes) {
    if (notes.empty()) return text;
    std::string out;
    size_t at = 0, i = 0;
    for (u32 row = 0; at < text.size(); ++row) {
        const size_t end = std::min(text.find('\n', at), text.size());
        out.append(text, at, end - at);
        for (bool first = true; i < notes.size() && notes[i].row <= row; ++i)
            if (notes[i].row == row) { out += std::exchange(first, false) ? " " + std::string(1, kNoteMark) + "// " : "; "; out += notes[i].text; }
        if (end < text.size()) out += '\n';
        at = end + 1;
    }
    return out;
}

std::string Decompiler::decompile(const analysis::Function& fn, const Tweaks& tweaks, Details* details, bool marked) {
    if (fn.blocks.empty() || !fn.block(fn.entry)) return "// no code\n";
    static std::mutex giants;
    std::unique_lock<std::mutex> alone(giants, std::defer_lock);
    while (fn.insns.size() > kLarge * 3 && !alone.try_lock()) {
        if (stop_ && *stop_) return {};
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    Flow flow(prog_, fn, stop_, tweaks.unwinds, tweaks.untangle);
    try {
        flow.run();
    } catch (const Flow::Stopped&) {
        return {};
    } catch (const Flow::TooBig&) {
        return "// This function is too big to decompile (" + std::to_string(fn.insns.size()) + " instructions)\n";
    }
    Printer printer(flow, tweaks);
    std::string text = printer.run();
    Details own;
    const bool notes = !details && (!tweaks.notes.empty() || !commentsIn(prog_, fn, tweaks.unwinds, true).empty());
    if (notes) details = &own;
    u32 skipped = 0;
    if (fn.cut) { ++skipped; text = "// Only the first " + std::to_string(fn.insns.size()) + " instructions of this function were analyzed\n" + text; }
    if (details) {
        *details = {printer.args(), printer.returnType(), printer.returnWhere(), printer.variables(), printer.fields(), printer.places(), {}, {}, printer.declared(), printer.head() + skipped, printer.body() + skipped, fn.entry};
        details->unwinds = tweaks.unwinds;
        for (auto& [row, key] : details->declared) row += skipped;
        details->rows.assign((size_t)std::count(text.begin(), text.end(), '\n') + 1, 0);
        for (auto& [va, row] : details->places) {
            row += skipped;
            if (row < details->rows.size() && !details->rows[row]) details->rows[row] = va;
        }
        std::stable_sort(details->places.begin(), details->places.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        auto mains = printer.mains();
        for (auto& m : mains) m.row += skipped;
        Starts(prog_, fn, *details).find(mains, text);
    }
    if (notes) text = withNotes(text, notesOf(prog_, fn, own, tweaks));
    return marked ? text : unmarked(text);
}

}
