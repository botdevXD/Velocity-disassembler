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
    u32 skipped = 0;
    if (fn.cut) { ++skipped; text = "// Only the first " + std::to_string(fn.insns.size()) + " instructions of this function were analyzed\n" + text; }
    if (details) {
        *details = {printer.args(), printer.returnType(), printer.returnWhere(), printer.variables(), printer.fields(), printer.places(), {}};
        details->rows.assign((size_t)std::count(text.begin(), text.end(), '\n') + 1, 0);
        for (auto& [va, row] : details->places) {
            row += skipped;
            if (row < details->rows.size() && !details->rows[row]) details->rows[row] = va;
        }
        std::stable_sort(details->places.begin(), details->places.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    }
    return marked ? text : unmarked(text);
}

}
