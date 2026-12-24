#include "analysis/TypeNames.h"
#include "core/Demangle.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <tuple>
#include <unordered_map>

namespace velocity_dism::analysis {

const char* kindText(TypeName::Kind kind, bool mac) {
    static const char* const kWindows[] = {"vftable", "Type Descriptor", "Complete Object Locator", "Class Hierarchy Descriptor", "Base Class Array",
                                           "Base Class Descriptor", "ThrowInfo", "CatchableTypeArray", "Type name", ""};
    if (mac && kind == TypeName::Table) return "vtable";
    if (mac && kind == TypeName::Type) return "typeinfo";
    if (mac && kind == TypeName::Text) return "typeinfo name";
    return kWindows[std::min(kind, TypeName::Kinds)];
}

std::string wholeName(const TypeName& t, bool mac) {
    const std::string kind = kindText(t.kind, mac);
    if (mac) return "`" + kind + " for'" + t.type;
    if (t.kind == TypeName::Thrown || t.kind == TypeName::Catchable) return t.type + " " + kind;
    if (t.kind == TypeName::Type) return t.type + " `RTTI " + kind + "'";
    if (t.kind == TypeName::Base) return t.type + "::`RTTI " + kind + " " + t.note + "'";
    if (t.kind == TypeName::Table) return t.type + "::`vftable'" + (t.note.empty() ? "" : "{for `" + t.note.substr(4) + "'}");
    return t.type + "::`RTTI " + kind + "'";
}

static bool starts(const std::string& s, const char* with) { return s.compare(0, std::strlen(with), with) == 0; }

static bool number(const std::string& s, size_t& at, std::string& out) {
    const bool minus = at < s.size() && s[at] == '?';
    at += minus;
    if (at >= s.size()) return false;
    u64 v = 0;
    if (std::isdigit((unsigned char)s[at])) v = (u64)(s[at++] - '0') + 1;
    else {
        while (at < s.size() && s[at] >= 'A' && s[at] <= 'P') v = v << 4 | (u64)(s[at++] - 'A');
        if (at >= s.size() || s[at++] != '@') return false;
    }
    out += (out.empty() ? "at (" : ",") + std::string(minus ? "-" : "") + std::to_string(v);
    return true;
}

static std::string classCode(const std::string& symbol, TypeName& t) {
    static constexpr std::pair<const char*, TypeName::Kind> kKinds[] = {
        {"??_7", TypeName::Table}, {"??_R0", TypeName::Type}, {"??_R1", TypeName::Base}, {"??_R2", TypeName::Bases}, {"??_R3", TypeName::Hierarchy}, {"??_R4", TypeName::Locator},
        {"_TI", TypeName::Thrown}, {"_CTA", TypeName::Catchable}, {"__ZTV", TypeName::Table}, {"__ZTI", TypeName::Type}, {"__ZTS", TypeName::Text},
        {"_ZTV", TypeName::Table}, {"_ZTI", TypeName::Type}, {"_ZTS", TypeName::Text}};
    size_t at = 0;
    for (const auto& [with, kind] : kKinds) if (starts(symbol, with)) { t.kind = kind; at = std::strlen(with); break; }
    if (!at || symbol[1] == '_' || symbol[1] == 'Z') return {};
    const auto until = [&](const char* tail) {
        const size_t n = std::strlen(tail);
        return symbol.size() > at + n && symbol.compare(symbol.size() - n, n, tail) == 0 ? symbol.substr(at, symbol.size() - n - at) : std::string();
    };
    std::string code;
    if (t.kind == TypeName::Thrown || t.kind == TypeName::Catchable) {
        while (at < symbol.size() && std::isdigit((unsigned char)symbol[at])) ++at;
        while (at + 1 < symbol.size() && std::strchr("CVU", symbol[at])) ++at;
        code = symbol.substr(at);
    } else if (t.kind == TypeName::Type) code = until("@8");
    else {
        if (t.kind == TypeName::Base) {
            for (int i = 0; i < 4; ++i) if (!number(symbol, at, t.note)) return {};
            t.note += ")";
        }
        code = until(t.kind == TypeName::Table || t.kind == TypeName::Locator ? "6B@" : "8");
        if (!code.empty()) code = "?AV" + code;
    }
    if (code.size() > 3 && (starts(code, "?AU") || starts(code, "?AT"))) code[2] = 'V';
    return code;
}

static std::string described(const std::string& code) {
    static const std::string kTail = " `RTTI Type Descriptor'";
    Demangled d;
    if (!demangle("??_R0" + code + "@8", d) || d.name.size() <= kTail.size() || d.name.compare(d.name.size() - kTail.size(), kTail.size(), kTail) != 0) return {};
    return d.name.substr(0, d.name.size() - kTail.size());
}

std::string thrownType(const std::string& symbol) {
    TypeName t;
    const std::string code = classCode(symbol, t);
    return t.kind == TypeName::Thrown && !code.empty() ? described(code) : "";
}

static void decode(const std::string& symbol, TypeName& t) {
    Demangled d;
    const std::string n = demangle(symbol, d) ? t.kind == TypeName::Locator ? d.full : d.name : symbol;
    if (symbol[1] == '_' || symbol[1] == 'Z') {
        const size_t at = n.find('\'');
        t.type = n[0] == '`' && at != std::string::npos ? n.substr(at + 1) : n;
        return;
    }
    const size_t at = n.rfind(t.kind == TypeName::Table ? "::`vftable'" : t.kind == TypeName::Type ? " `RTTI " : "::`RTTI ");
    if (at == std::string::npos) { t.type = n; return; }
    t.type = n.substr(0, at);
    if (starts(t.type, "const ")) t.type.erase(0, 6);
    if (const size_t of = n.find("{for `", at); of != std::string::npos && n.size() > of + 8) t.note = "for " + n.substr(of + 6, n.size() - of - 8);
}

std::vector<TypeName> typeNames(const Program& prog, ThreadPool& pool) {
    const auto& names = prog.rtti().names;
    std::vector<TypeName> all(names.size());
    std::vector<std::string> codes(names.size());
    pool.parallelFor(0, names.size(), [&](size_t i) {
        all[i].rva = names[i].first;
        codes[i] = classCode(names[i].second, all[i]);
    });
    std::unordered_map<std::string, std::string> types;
    std::vector<std::pair<const std::string, std::string>*> each;
    for (const std::string& c : codes) if (!c.empty()) if (const auto [it, fresh] = types.try_emplace(c); fresh) each.push_back(&*it);
    pool.parallelFor(0, each.size(), [&](size_t i) { each[i]->second = described(each[i]->first); });
    pool.parallelFor(0, names.size(), [&](size_t i) {
        if (const auto it = types.find(codes[i]); it != types.end() && !it->second.empty()) all[i].type = it->second;
        else if (all[i].kind != TypeName::Kinds) decode(names[i].second, all[i]);
    });
    std::erase_if(all, [](const TypeName& t) { return t.kind == TypeName::Kinds; });
    std::vector<u32> order(all.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = (u32)i;
    std::sort(order.begin(), order.end(), [&](u32 a, u32 b) {
        const int c = all[a].type.compare(all[b].type);
        return c ? c < 0 : std::tie(all[a].kind, all[a].rva) < std::tie(all[b].kind, all[b].rva);
    });
    std::vector<TypeName> out;
    out.reserve(all.size());
    for (u32 i : order) out.push_back(std::move(all[i]));
    return out;
}

static bool within(const std::string& text, const std::string& want) {
    return std::search(text.begin(), text.end(), want.begin(), want.end(), [](char a, char b) { return std::tolower((unsigned char)a) == b; }) != text.end();
}

std::vector<u32> filterTypeNames(const Program& prog, const std::vector<TypeName>& all, const std::string& words, ThreadPool& pool) {
    std::vector<std::string> want;
    for (size_t i = 0; i < words.size();) {
        const size_t end = std::min(words.find(' ', i), words.size());
        if (end > i) want.push_back(words.substr(i, end - i));
        i = end + 1;
    }
    for (std::string& w : want) for (char& c : w) c = (char)std::tolower((unsigned char)c);
    std::vector<char> hit(all.size(), 1);
    const Image& img = *prog.image();
    const bool mac = img.isUnix();
    if (!want.empty())
        pool.parallelFor(0, all.size(), [&](size_t i) {
            const VA va = img.rvaToVA(all[i].rva);
            const char* const symbol = img.symbolForVA(va);
            const std::string name = wholeName(all[i], mac), raw = symbol ? symbol : "", own = prog.hasName(va) ? prog.nameForVA(va) : "";
            for (const std::string& w : want) if (!within(name, w) && !within(raw, w) && !within(own, w)) { hit[i] = 0; return; }
        });
    std::vector<u32> out;
    for (size_t i = 0; i < all.size(); ++i) if (hit[i]) out.push_back((u32)i);
    return out;
}

}
