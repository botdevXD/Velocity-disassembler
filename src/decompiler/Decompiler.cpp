#include "decompiler/Decompiler.h"
#include "decompiler/Flow.h"
#include "decompiler/Printer.h"
#include "core/Names.h"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <mutex>
#include <thread>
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

static std::vector<RVA> commentsIn(const analysis::Program& prog, const analysis::Function& fn, bool one = false) {
    std::vector<RVA> out;
    const auto& all = prog.comments();
    if (all.empty()) return out;
    std::vector<const analysis::Function*> parts{&fn};
    for (size_t i = 0; i < parts.size() && parts.size() < 2000; ++i)
        if (const analysis::Guarded* g = prog.guardsOf(*parts[i]))
            for (const analysis::Guard& t : g->tries) {
                const analysis::Function* f = t.funclet && t.handler ? prog.function(prog.image()->rvaToVA(t.handler)) : nullptr;
                if (f && std::find(parts.begin(), parts.end(), f) == parts.end()) parts.push_back(f);
            }
    for (const analysis::Function* f : parts)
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

i64 rowOf(const analysis::Function& fn, const Details& d, VA va, bool exact) {
    const auto& all = d.places;
    if (all.empty()) return -1;
    const auto it = std::lower_bound(all.begin(), all.end(), va, [](const auto& p, VA x) { return p.first < x; });
    if (it != all.end() && it->first == va) return it->second;
    if (exact) return -1;
    auto b = std::upper_bound(fn.blocks.begin(), fn.blocks.end(), va, [](VA v, const analysis::BasicBlock& x) { return v < x.start; });
    if (b == fn.blocks.begin() || va >= (--b)->end) return -1;
    if (it != all.end() && it->first < b->end) return it->second;
    if (it != all.begin() && std::prev(it)->first >= b->start) return std::prev(it)->second;
    return it != all.end() ? it->second : all.back().second;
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
    for (const RVA rva : commentsIn(prog, fn)) {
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
    Flow flow(prog_, fn, stop_);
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
    const bool notes = !details && (!tweaks.notes.empty() || !commentsIn(prog_, fn, true).empty());
    if (notes) details = &own;
    u32 skipped = 0;
    if (fn.cut) { ++skipped; text = "// Only the first " + std::to_string(fn.insns.size()) + " instructions of this function were analyzed\n" + text; }
    if (details) {
        *details = {printer.args(), printer.returnType(), printer.returnWhere(), printer.variables(), printer.fields(), printer.places(), {}, printer.declared(), printer.head() + skipped, printer.body() + skipped};
        for (auto& [row, key] : details->declared) row += skipped;
        details->rows.assign((size_t)std::count(text.begin(), text.end(), '\n') + 1, 0);
        for (auto& [va, row] : details->places) {
            row += skipped;
            if (row < details->rows.size() && !details->rows[row]) details->rows[row] = va;
        }
        std::stable_sort(details->places.begin(), details->places.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    }
    if (notes) text = withNotes(text, notesOf(prog_, fn, own, tweaks));
    return marked ? text : unmarked(text);
}

}
