#include "analysis/Program.h"
#include "analysis/Signature.h"
#include "analysis/Unwind.h"
#include "core/Demangle.h"
#include "core/Names.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_set>

namespace velocity_dism::analysis {

Function* Program::function(VA entry) {
    auto it = funcs_.find(entry);
    return it == funcs_.end() ? nullptr : &it->second;
}

const Function* Program::function(VA entry) const {
    auto it = funcs_.find(entry);
    return it == funcs_.end() ? nullptr : &it->second;
}

static std::string hexName(const char* prefix, VA va) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%s_%llX", prefix, (unsigned long long)va);
    return buf;
}

std::string Program::pretty(const char* symbol, bool full) const {
    if (!isMangled(symbol)) return symbol;
    struct Entry { u64 id = 0; const char* symbol = nullptr; std::string name, full; };
    static thread_local std::vector<Entry> cache(4096);
    Entry& e = cache[(reinterpret_cast<uintptr_t>(symbol) * 0x9E3779B97F4A7C15ull) >> 52];
    if (e.id != image_->symbolsId() || e.symbol != symbol) {
        Demangled d;
        if (!demangle(symbol, d)) d.name = d.full = symbol;
        e = {image_->symbolsId(), symbol, std::move(d.name), std::move(d.full)};
    }
    return full ? e.full : e.name;
}

static std::string ownName(const Program& prog, const char* what, VA va, const std::string& name) {
    return prog.isFunctionStart(va) ? name.empty() ? hexName("sub", va) : name : hexName(what, va);
}

void Program::setDebug(std::shared_ptr<const DebugInfo> debug) {
    debug_ = std::move(debug);
    if (!debug_) return;
    image_->addSymbols(debug_->symbols(), true);
    image_->addFunctionStarts(debug_->starts());
}

std::string Program::plainName(VA va, const char* symbol) const {
    if (image_->isUnix()) {
        if (std::strncmp(symbol, "__imp_", 6) == 0 && image_->isExtern(va)) symbol += 6;
        if (isMangled(symbol)) return pretty(symbol, false);
        if (!image_->underscored()) return symbol;
        std::string s = symbol + (symbol[0] == '_' && symbol[1]);
        if (s.compare(0, 5, "OBJC_") == 0) std::replace(s.begin(), s.end(), '$', '_');
        return s;
    }
    if (image_->is64() || !debug_ || !image_->vaInImage(va)) return symbol;
    const u32 rva = static_cast<u32>(image_->vaToRVA(va));
    if (const auto* f = debug_->functionAt(rva)) return debug_->text(f->name);
    if (const auto* g = debug_->globalAt(rva)) return debug_->text(g->name);
    std::string s = symbol;
    const size_t at = s.rfind('@');
    if (at != std::string::npos && at > 0 && at + 1 < s.size() && s.find_first_not_of("0123456789", at + 1) == std::string::npos) s.resize(at);
    return (s[0] == '_' || s[0] == '@') && s.size() > 1 ? s.substr(1) : s;
}

std::string Program::nameForVA(VA va) const {
    if (auto it = names_.find(image_->vaToRVA(va)); it != names_.end()) return it->second;
    if (const char* s = image_->symbolForVA(va)) return isMangled(s) ? pretty(s, false) : plainName(va, s);
    const Function* f = function(va);
    return ownName(*this, "loc", va, f ? f->name : std::string());
}

std::string Program::fullName(VA va) const {
    if (auto it = names_.find(image_->vaToRVA(va)); it != names_.end()) return it->second;
    if (const char* s = image_->symbolForVA(va)) return pretty(s, true);
    return nameForVA(va);
}

std::string Program::shown(const std::string& symbol) {
    Demangled d;
    return demangle(symbol, d) ? d.full : symbol;
}

std::string Program::symbolName(VA va) const {
    if (hasName(va)) return nameForVA(va);
    const char* s = image_->symbolForVA(va);
    return s ? s : refName(va);
}

std::string Program::marked(VA va, std::string name) const {
    return !hasName(va) && image_->symbolForVA(va) ? markName(image_->vaToRVA(va), name) : name;
}

std::span<const XrefRec> Program::refsTo(VA va) const {
    if (!image_->vaInImage(va)) return {};
    const u32 rva = static_cast<u32>(image_->vaToRVA(va));
    const auto it = std::lower_bound(xrefs_.begin(), xrefs_.end(), rva, [](const XrefRec& x, u32 v) { return x.to < v; });
    auto end = it;
    while (end != xrefs_.end() && end->to == rva) ++end;
    return {xrefs_.data() + (it - xrefs_.begin()), static_cast<size_t>(end - it)};
}

std::vector<Xref> Program::xrefsTo(VA va) const {
    std::vector<Xref> out;
    if (!image_->vaInImage(va)) return out;
    const u32 rva = static_cast<u32>(image_->vaToRVA(va));
    auto it = std::lower_bound(xrefs_.begin(), xrefs_.end(), rva, [](const XrefRec& x, u32 v) { return x.to < v; });
    for (; it != xrefs_.end() && it->to == rva; ++it) out.push_back({image_->rvaToVA(it->from), va, it->kind});

    const u8* mem = image_->imageData();
    const u64 size = image_->imageSize();
    auto data = [&](u64 at) { out.push_back({image_->rvaToVA(at), va, XrefKind::Offset}); };

    const u64 stored = image_->storedAddress(va);
    if (!image_->is64() && image_->exactPointers()) {
        for (u32 r : image_->relocs()) {
            u32 v;
            if (r + 4ull > size) break;
            std::memcpy(&v, mem + r, 4);
            if (v == stored && !isCodeByte(image_->rvaToVA(r))) data(r);
        }
    } else {
        const size_t ptr = image_->is64() ? 8 : 4;
        for (const auto& s : image_->sections()) {
            const u64 end = std::min<u64>(s.rva + (s.virtualSize ? std::min(s.rawSize, s.virtualSize) : s.rawSize), size);
            for (u64 r = s.rva; r + ptr <= end; r += ptr) {
                u64 v = 0;
                std::memcpy(&v, mem + r, ptr);
                if (v == stored && !isCodeByte(image_->rvaToVA(r)) && image_->absToVA(r, v, (int)ptr)) data(r);
            }
        }
    }
    for (const auto& t : image_->rvaTables())
        for (u32 r = t.rva; r < t.end(); r += t.stride) {
            u32 v;
            std::memcpy(&v, mem + r, 4);
            if (v == rva) data(r);
        }
    for (const RttiField& f : rtti_.fields) {
        u32 v = 0;
        if (f.ref) std::memcpy(&v, mem + f.rva, 4);
        if (f.ref && v == rva) data(f.rva);
    }
    std::vector<u32> unwind;
    forEachRuntimeFunction(*image_, [&](u32 at, const u32* e, const UnwindRefs& u) {
        if (e[0] == rva || e[1] == rva) data(at);
        for (u32 r : {u.parent, u.handler}) {
            u32 v = 0;
            if (r) std::memcpy(&v, mem + r, 4);
            if (r && v == rva) unwind.push_back(r);
        }
    });
    std::sort(unwind.begin(), unwind.end());
    unwind.erase(std::unique(unwind.begin(), unwind.end()), unwind.end());
    for (u32 r : unwind) data(r);
    std::stable_sort(out.begin(), out.end(), [](const Xref& a, const Xref& b) { return a.from < b.from; });
    return out;
}

std::string Program::where(VA va) const {
    char buf[64];
    if (const Function* fn = functionContaining(va)) {
        if (va == fn->entry) return fn->name;
        std::snprintf(buf, sizeof(buf), "+%llX", static_cast<unsigned long long>(va - fn->entry));
        return fn->name + (va < fn->entry ? ":" + hexName("loc", va) : std::string(buf));
    }
    const Section* s = image_->sectionForVA(va);
    std::snprintf(buf, sizeof(buf), image_->is64() ? ":%016llX" : ":%08llX", static_cast<unsigned long long>(va));
    if (!s) return std::string("HEADER") + buf;
    if (!s->name.empty()) return s->name + buf;
    char seg[16];
    std::snprintf(seg, sizeof(seg), "seg%03zu", static_cast<size_t>(s - image_->sections().data()));
    return std::string(seg) + buf;
}

std::string escapeC(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:   out += c;
        }
    }
    return out;
}

std::string unescapeC(const std::string& s) {
    static constexpr char kFrom[] = "\"\\nrt", kTo[] = "\"\\\n\r\t";
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        const char* at = s[i] == '\\' && i + 1 < s.size() && s[i + 1] ? std::strchr(kFrom, s[i + 1]) : nullptr;
        out += at ? kTo[at - kFrom] : s[i];
        i += at != nullptr;
    }
    return out;
}

void Program::setGuards(std::vector<Guarded> guards) {
    guards_ = std::move(guards);
    std::stable_sort(guards_.begin(), guards_.end(), [](const Guarded& a, const Guarded& b) { return a.fn < b.fn; });
}

const Guarded* Program::guardsOf(const Function& fn) const {
    const u32 rva = static_cast<u32>(image_->vaToRVA(fn.entry));
    const auto it = std::lower_bound(guards_.begin(), guards_.end(), rva, [](const Guarded& g, u32 r) { return g.fn < r; });
    return it != guards_.end() && it->fn == rva && rva ? &*it : nullptr;
}

const Function* Program::ownerOf(const Function& fn) const {
    const Function* top = &fn;
    for (int depth = 0; depth < 16; ++depth) {
        const u32 rva = static_cast<u32>(image_->vaToRVA(top->entry));
        const auto it = std::find_if(guards_.begin(), guards_.end(), [&](const Guarded& g) {
            return std::any_of(g.tries.begin(), g.tries.end(), [&](const Guard& t) { return t.funclet && t.handler == rva; });
        });
        const Function* up = it == guards_.end() ? nullptr : function(image_->rvaToVA(it->fn));
        if (!up || up == top) break;
        top = up;
    }
    return top;
}

void Program::setRtti(Rtti rtti) {
    rtti_ = std::move(rtti);
    image_->addSymbols(rtti_.names, false);
}

const RttiField* Program::rttiAt(u32 rva) const {
    const auto it = std::lower_bound(rtti_.fields.begin(), rtti_.fields.end(), rva, [](const RttiField& f, u32 r) { return f.rva < r; });
    return it != rtti_.fields.end() && it->rva == rva ? &*it : nullptr;
}

u8 Program::accessAt(VA va) const {
    if (!image_->vaInImage(va)) return 0;
    u32 rva = static_cast<u32>(image_->vaToRVA(va));
    auto it = std::lower_bound(data_.begin(), data_.end(), rva,
                               [](const DataItem& d, u32 r) { return d.rva < r; });
    return it != data_.end() && it->rva == rva ? it->access : 0;
}

int Program::dataWidth(VA va) const {
    if (madeStringAt(va)) return 0;
    if (debug_ && image_->vaInImage(va))
        if (const auto* g = debug_->globalAt(static_cast<u32>(image_->vaToRVA(va)))) {
            using Kind = DebugInfo::Kind;
            const auto t = debug_->type(g->type);
            const bool scalar = t.kind == Kind::Int || t.kind == Kind::Float || t.kind == Kind::Bool || t.kind == Kind::Char || t.kind == Kind::Pointer || t.kind == Kind::Enum;
            if (scalar && (t.size == 1 || t.size == 2 || t.size == 4 || t.size == 8)) return static_cast<int>(t.size);
        }
    if (const u32 n = image_->sizeAt(va); n == 1 || n == 2 || n == 4 || n == 8) return static_cast<int>(n);
    u8 a = accessAt(va);
    return a & kAcc8 ? 8 : a & kAcc4 ? 4 : a & kAcc2 ? 2 : a & kAcc1 ? 1 : a & kAcc16 ? 16 : 0;
}

void Program::markCode(u32 from, u32 to) {
    to = static_cast<u32>(std::min<u64>(to, image_->imageSize()));
    while (from < to) {
        const u32 n = std::min(64 - (from & 63), to - from);
        std::atomic_ref<u64>(codeMap_[from >> 6]).fetch_or((n == 64 ? ~0ull : (1ull << n) - 1) << (from & 63), std::memory_order_relaxed);
        from += n;
    }
}

bool Program::isCodeByte(VA va) const {
    if (codeMap_.empty() || !image_->vaInImage(va)) return false;
    RVA r = image_->vaToRVA(va);
    return (codeMap_[r >> 6] >> (r & 63)) & 1;
}

static bool isTextByte(u8 c) { return (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t'; }

std::optional<Program::MadeString> Program::textFrom(RVA rva) const {
    const Section* sec = image_->sectionForVA(image_->rvaToVA(rva));
    const RVA end = std::min<RVA>(image_->imageSize(), sec ? sec->rva + (sec->virtualSize ? std::min(sec->virtualSize, sec->rawSize) : sec->rawSize) : 0);
    const u8* mem = image_->imageData();
    const auto data = [&](RVA r) { return r < end && !isCodeByte(image_->rvaToVA(r)); };
    constexpr u32 kLongest = 1u << 20;
    u32 n = 0, m = 0;
    while (n < kLongest && data(rva + n) && isTextByte(mem[rva + n])) ++n;
    while (m < kLongest && data(rva + 2 * m) && data(rva + 2 * m + 1) && isTextByte(mem[rva + 2 * m]) && !mem[rva + 2 * m + 1]) ++m;
    if (m >= 2 && m > n) return MadeString{2 * m + (data(rva + 2 * m) && data(rva + 2 * m + 1) && !mem[rva + 2 * m] && !mem[rva + 2 * m + 1] ? 2u : 0u), true};
    if (!n) return std::nullopt;
    return MadeString{n + (data(rva + n) && !mem[rva + n] ? 1u : 0u), false};
}

StringLit Program::textOf(RVA rva, const MadeString& s) const {
    const u8* p = image_->imageData() + rva;
    const size_t step = s.wide ? 2 : 1;
    StringLit out{{}, s.wide, s.bytes};
    for (size_t i = 0; i + step <= s.bytes && p[i]; i += step) out.text += static_cast<char>(p[i]);
    return out;
}

std::string Program::makeString(VA va) {
    if (!image_->vaInImage(va) || isCodeByte(va)) return "There is no data at this address";
    const RVA rva = image_->vaToRVA(va);
    const auto s = textFrom(rva);
    if (!s) return "There is no text here";
    if (madeStringAt(va)) dropString(va);
    for (auto it = strings_.lower_bound(rva); it != strings_.end() && it->first < rva + s->bytes;) it = strings_.erase(it);
    strings_[rva] = *s;
    return {};
}

bool Program::dropString(VA va) {
    const auto* s = madeStringAt(va);
    return s && strings_.erase(s->first);
}

void Program::setMadeStrings(const std::map<RVA, MadeString>& all) {
    for (const auto& [rva, s] : all)
        if (rva < image_->imageSize()) makeString(image_->rvaToVA(rva));
}

const std::pair<const RVA, Program::MadeString>* Program::madeStringAt(VA va) const {
    if (strings_.empty() || !image_->vaInImage(va)) return nullptr;
    const RVA rva = image_->vaToRVA(va);
    auto it = strings_.upper_bound(rva);
    if (it == strings_.begin() || rva - (--it)->first >= it->second.bytes) return nullptr;
    return &*it;
}

std::optional<StringLit> Program::stringAt(VA va, size_t minLen) const {
    if (const auto* s = madeStringAt(va); s && s->first == image_->vaToRVA(va)) return textOf(s->first, s->second);
    const Section* sec = image_->sectionForVA(va);
    const u8* p = image_->ptrFromVA(va);
    if (!sec || !p || isCodeByte(va)) return std::nullopt;
    RVA    rva   = image_->vaToRVA(va);
    size_t avail = std::min<size_t>(image_->imageSize(),
                                    sec->rva + std::max(sec->virtualSize, sec->rawSize)) - rva;
    size_t n = 0;
    while (n < avail && isTextByte(p[n])) ++n;
    if (n >= minLen && n < avail && p[n] == 0)
        return StringLit{std::string(reinterpret_cast<const char*>(p), n), false, n + 1};
    size_t m = 0;
    while (2 * m + 1 < avail && isTextByte(p[2 * m]) && p[2 * m + 1] == 0) ++m;
    if (m >= minLen && 2 * m + 1 < avail && p[2 * m] == 0 && p[2 * m + 1] == 0) {
        StringLit s{std::string(m, ' '), true, 2 * m + 2};
        for (size_t i = 0; i < m; ++i) s.text[i] = static_cast<char>(p[2 * i]);
        return s;
    }
    return std::nullopt;
}

std::optional<StringLit> Program::shortStringAt(VA va) const {
    const Section* sec = image_->sectionForVA(va);
    if (!sec || sec->writable || hasName(va) || image_->symbolForVA(va) || !image_->vaInImage(va, 4)) return std::nullopt;
    auto s = stringAt(va, 1);
    if (!s || s->wide || s->text.size() > 3) return std::nullopt;
    const std::string& t = s->text;
    for (size_t i = 0; i < t.size(); ++i) if (t[i] == '\r' && (i + 1 == t.size() || t[i + 1] != '\n')) return std::nullopt;
    if (t.size() == 1 && (t[0] == '\t' || (t[0] >= '0' && t[0] <= '9'))) return std::nullopt;
    const u8 a = accessAt(va);
    if (a & (kAcc8 | kAcc16) || (a & kAcc4 && t.size() < 3)) return std::nullopt;
    return s;
}

std::string Program::quotedAt(VA va) const {
    constexpr size_t kMost = 120;
    const u8 access = accessAt(va);
    auto s = access && !(access & kAccAddr) && !madeStringAt(va) ? std::nullopt : stringAt(va);
    if (!s) return {};
    if (s->text.size() > kMost) s->text = s->text.substr(0, kMost) + "...";
    return (s->wide ? "L\"" : "\"") + escapeC(s->text) + "\"";
}

std::string Program::refName(VA va, int loadWidth, bool full) const {
    if (image_->isExtern(va) && !image_->symbolForVA(va))
        if (u32 behind = 0; image_->importAt(va, &behind) && behind) {
            char b[24];
            std::snprintf(b, sizeof(b), full ? behind > 9 ? "+%Xh" : "+%X" : " + %u", behind);
            return refName(va - behind, 0, full) + b;
        }
    if (hasName(va) || image_->symbolForVA(va) || funcs_.count(va) || isCodeByte(va))
        return full ? fullName(va) : nameForVA(va);
    if (image_->vaInImage(va))
        if (const RttiField* f = rttiAt((u32)image_->vaToRVA(va)); f && f->start && f->size == 4) return hexName("stru", va);
    if (const auto* s = madeStringAt(va)) {
        const VA start = image_->rvaToVA(s->first);
        const u32 behind = static_cast<u32>(va - start);
        if (!behind) return hexName("str", va);
        char b[24];
        std::snprintf(b, sizeof(b), full ? behind > 9 ? "+%Xh" : "+%X" : " + %u", behind);
        return refName(start, 0, full) + b;
    }
    if (!loadWidth) {
        u8 a = accessAt(va);
        if ((a == 0 || (a & kAccAddr)) && stringAt(va)) return hexName("str", va);
    }
    int w = dataWidth(va);
    if (!w) w = loadWidth;
    if (!w && !image_->isCodeSection(va))
        w = va % 8 == 0 && image_->is64() ? 8 : va % 4 == 0 ? 4 : 1;
    if (const int ptr = image_->is64() ? 8 : 4; w == ptr && image_->vaInImage(va)) {
        u64 v = 0;
        if (image_->readBytes(va, &v, ptr) && v)
            if (const auto to = image_->absToVA(image_->vaToRVA(va), v, ptr); to && image_->sectionForVA(*to)) return hexName("off", va);
    }
    return hexName(w == 8 ? "qword" : w == 4 ? "dword" : w == 2 ? "word"
                 : w == 1 ? "byte" : w == 16 ? "xmmword" : "unk", va);
}

static std::optional<VA> addressInName(const std::string& name, bool exact) {
    static const char* kPrefixes[] = {"sub", "loc", "str", "off", "qword", "dword", "word",
                                      "byte", "xmmword", "unk", "stru", "algn"};
    for (const char* p : kPrefixes) {
        const size_t n = std::strlen(p);
        if (name.compare(0, n, p) != 0 || name.size() <= n + 1 || name[n] != '_') continue;
        char* end = nullptr;
        const VA va = std::strtoull(name.c_str() + n + 1, &end, 16);
        if (*end == 0 && (!exact || hexName(p, va) == name)) return va;
    }
    return std::nullopt;
}

std::optional<VA> Program::resolveName(const std::string& name) const {
    if (isMarked(name)) return image_->rvaToVA(markedAt(name));
    if (auto va = named(name)) return va;
    if (auto va = addressInName(name, false); va && image_->vaInImage(*va)) return va;
    if (auto va = image_->symbolNamed(name)) return va;
    if (auto va = image_->symbolNamed("_" + name)) return va;
    for (const auto& [va, fn] : funcs_) if (fn.name == name) return va;
    for (const auto& s : image_->imports()) if (s.name == name) return s.iatVA;
    for (const auto& s : image_->exports()) if (s.name == name && s.va) return s.va;
    const size_t from = name.find_last_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");
    const std::string last = from == std::string::npos ? name : name.substr(from + 1);
    if (last.empty()) return std::nullopt;
    std::optional<VA> stub;
    for (const auto& [va, fn] : funcs_) {
        const char* s = image_->symbolForVA(va);
        if (!s || !isMangled(s) || !std::strstr(s, last.c_str()) || nameForVA(va) != name) continue;
        if (!fn.thunk) return va;
        if (!stub) stub = va;
    }
    return stub;
}

bool Program::neverReturns(VA target) const {
    if (const Function* f = function(target)) return f->noreturn;
    return namedNoReturn(target);
}

const char* Program::importName(VA va) const { return image_->importAt(va); }

char Program::importReturn(VA va) const {
    const char* name = importName(va);
    if (!name) return 0;
    struct Entry { u64 id = 0; const char* name = nullptr; char kind = 0; };
    static thread_local std::vector<Entry> cache(1024);
    Entry& e = cache[(reinterpret_cast<uintptr_t>(name) * 0x9E3779B97F4A7C15ull) >> 54];
    if (e.id != image_->symbolsId() || e.name != name) e = {image_->symbolsId(), name, returnOf(name, image_->format())};
    return e.kind;
}

char Program::returnKind(VA target) const {
    for (int hop = 0; hop < 4; ++hop) {
        const Function* f = function(target);
        if (!f) return importReturn(target);
        if (!f->thunk) return f->bareRax ? 'v' : 0;
        if (!f->jump().hasTarget) return f->slot ? importReturn(f->slot) : 0;
        target = f->jump().target;
    }
    return 0;
}

static bool neverReturnsOnUnix(const char* s, bool underscored) {
    static const std::unordered_set<std::string> kNames = {
        "abort", "exit", "_exit", "_Exit", "quick_exit", "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_throw_bad_array_new_length",
        "__cxa_pure_virtual", "__cxa_deleted_virtual", "_Unwind_Resume", "__clang_call_terminate", "__stack_chk_fail", "__assert_rtn", "__assert_fail", "__chk_fail_overflow",
        "objc_exception_throw", "objc_exception_rethrow", "objc_terminate", "longjmp", "_longjmp", "siglongjmp", "pthread_exit", "err", "errx", "verr", "verrx",
        "abort_report_np", "NSUnimplementedMethod_", "xpc_main", "dispatch_main", "UIApplicationMain", "_os_crash", "__swift_runtime_failure",
        "__chk_fail", "__fortify_fail", "__assert_perror_fail", "__assert", "__longjmp_chk", "__libc_fatal", "__stack_chk_fail_local", "__libc_start_main", "thrd_exit"};
    if (underscored && *s++ != '_') return false;
    if (std::strncmp(s, "_Z", 2) != 0) return kNames.count(s) != 0;
    return std::strstr(s, "__throw_") || !std::strcmp(s, "_ZSt9terminatev") || !std::strcmp(s, "_ZSt10unexpectedv") ||
           !std::strncmp(s, "_ZSt17rethrow_exception", 23);
}

bool Program::namedNoReturn(VA target) const {
    static const char* kNames[] = {"ExitProcess", "ExitThread", "FatalExit", "RaiseFailFastException",
                                   "_CxxThrowException", "abort", "exit", "_exit", "quick_exit",
                                   "terminate", "_invoke_watson", "_invalid_parameter_noinfo_noreturn",
                                   "__report_rangecheckfailure", "RtlExitUserThread", "FreeLibraryAndExitThread"};
    if (image_->isUnix()) {
        const char* s = image_->importAt(target);
        if (!s) s = image_->symbolForVA(target);
        return s && neverReturnsOnUnix(s, image_->underscored());
    }
    if (const char* sym = image_->symbolForVA(target)) {
        const std::string s = sym;
        for (const char* n : kNames) {
            size_t len = std::char_traits<char>::length(n);
            if (s.size() >= len && s.compare(s.size() - len, len, n) == 0 &&
                (s.size() == len || s[s.size() - len - 1] == '.' || s[s.size() - len - 1] == '!')) return true;
        }
    }
    return false;
}

static bool ownsInsn(const Function& fn, VA va) {
    auto it = std::upper_bound(fn.insns.begin(), fn.insns.end(), va,
                               [](VA v, const disasm::Instruction& in) { return v < in.address; });
    if (it == fn.insns.begin()) return false;
    --it;
    return va < it->address + it->length;
}

const Function* Program::functionContaining(VA va) const {
    if (const Function* f = function(va)) return f;
    if (!isCodeByte(va)) return nullptr;
    auto it = funcs_.upper_bound(va);
    if (it != funcs_.begin() && ownsInsn(std::prev(it)->second, va)) return &std::prev(it)->second;
    for (const auto& [entry, fn] : funcs_)
        if (va < fn.end && ownsInsn(fn, va)) return &fn;
    return nullptr;
}

std::string Program::defaultName(VA entry) const {
    if (const char* s = image_->symbolForVA(entry)) return s;
    return unnamed(entry);
}

std::string Program::unnamed(VA entry) const { return entry == image_->entryPoint() ? "start" : hexName("sub", entry); }

std::optional<VA> Program::named(const std::string& name) const {
    auto it = byName_.find(name);
    return it == byName_.end() ? std::nullopt : std::optional<VA>(image_->rvaToVA(it->second));
}

static bool validName(const std::string& s) {
    bool start = true;
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = (unsigned char)s[i];
        if (c == ':' && !start && i + 1 < s.size() && s[i + 1] == ':') { ++i; start = true; continue; }
        const bool digit = c >= '0' && c <= '9';
        if (!(digit && !start) && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !std::strchr("_$?@", c)) return false;
        start = false;
    }
    return !start && s.size() <= 511;
}

BasicBlock* Program::unlabelled(VA va, const Function*& fn) const {
    fn = functionContaining(va);
    const size_t i = fn && fn->entry != va ? fn->blockIndex(va) : Function::kNoBlock;
    return i == Function::kNoBlock || fn->blocks[i].label ? nullptr : &fn->blocks[i];
}

bool Program::canLabel(VA va) const {
    const Function* fn = nullptr;
    return unlabelled(va, fn) != nullptr;
}

void Program::setName(RVA rva, const std::string& name) {
    if (auto it = names_.find(rva); it != names_.end()) { byName_.erase(it->second); names_.erase(it); }
    if (!name.empty()) { names_[rva] = name; byName_[name] = rva; }
    const VA va = image_->rvaToVA(rva);
    if (Function* fn = function(va)) fn->name = !name.empty() ? name : image_->symbolForVA(va) ? fullName(va) : defaultName(va);
    const Function* in = nullptr;
    if (BasicBlock* b = name.empty() ? nullptr : unlabelled(va, in)) {
        b->label = true;
        for (++b; b != in->blocks.data() + in->blocks.size(); ++b) ++b->labels;
    }
}

std::string Program::rename(VA va, const std::string& name) {
    if (!image_->vaInImage(va)) return "That address is not in the image";
    const char* sym = image_->symbolForVA(va);
    const auto made = addressInName(name, true);
    if (name.empty() || (made && *made == va) || (sym && name == sym) || (function(va) && defaultName(va) == name)) {
        setName(image_->vaToRVA(va), {});
        return {};
    }
    if (!validName(name)) return "Use letters, digits, _ $ ? @ and ::, not starting with a digit";
    if (made) return name + " is a name Velocity Dism makes for another address";
    if (auto at = resolveName(name); at && *at != va) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%llX", (unsigned long long)*at);
        return name + " is already used at " + buf;
    }
    setName(image_->vaToRVA(va), name);
    return {};
}

void Program::setNames(const std::map<RVA, std::string>& names) {
    for (const auto& [rva, name] : names)
        if (rva < image_->imageSize() && validName(name) && !byName_.count(name)) setName(rva, name);
}

std::string cleanComment(const std::string& s) {
    constexpr size_t kLongest = 4000;
    std::string out;
    for (const char c : s) {
        const char to = (unsigned char)c < ' ' || c == 0x7F ? ' ' : c;
        if (to != ' ' || (!out.empty() && out.back() != ' ')) out += to;
    }
    if (out.size() > kLongest) {
        out.resize(kLongest);
        while (!out.empty() && ((unsigned char)out.back() & 0xC0) == 0x80) out.pop_back();
        if (!out.empty() && (unsigned char)out.back() >= 0xC0) out.pop_back();
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

void Program::setComment(RVA rva, const std::string& text) {
    if (rva >= image_->imageSize()) return;
    std::string s = cleanComment(text);
    if (s.empty()) comments_.erase(rva); else comments_[rva] = std::move(s);
}

void Program::setComments(const std::map<RVA, std::string>& all) { for (const auto& [rva, text] : all) setComment(rva, text); }

const std::string* Program::comment(VA va) const {
    if (comments_.empty()) return nullptr;
    const auto it = comments_.find(image_->vaToRVA(va));
    return it == comments_.end() ? nullptr : &it->second;
}

void Program::rebase(VA newBase, ThreadPool* pool) {
    const u64 delta = newBase - image_->imageBase();
    if (delta == 0) return;
    image_->setImageBase(newBase);

    const auto move = [&](size_t i, unsigned) {
        Function& fn = funcs_.at(i);
        fn.entry += delta;
        fn.end   += delta;
        if (fn.slot) fn.slot += delta;
        if (fn.name.rfind("sub_", 0) == 0 && !hasName(fn.entry)) fn.name = hexName("sub", fn.entry);
        for (auto& insn : fn.insns) {
            insn.address += delta;
            if (insn.hasTarget) insn.target += delta;
        }
        for (auto& b : fn.blocks) {
            b.start += delta;
            b.end   += delta;
            for (auto& s : b.succs) s += delta;
            for (auto& p : b.preds) p += delta;
        }
        for (auto& sw : fn.switches) {
            sw.jmp   += delta;
            sw.idxAt += delta;
            for (auto& c : sw.cases) c.second += delta;
        }
        for (auto& c : fn.callees) c += delta;
    };
    if (pool) pool->parallelWork(0, funcs_.size(), 256, move);
    else for (size_t i = 0; i < funcs_.size(); ++i) move(i, 0);
    funcs_.shift(static_cast<i64>(delta));
}

}
