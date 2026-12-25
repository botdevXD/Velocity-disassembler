#include "mcp/Tools.h"
#include "analysis/AsmPrinter.h"
#include "analysis/DataRefs.h"
#include "core/Names.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <regex>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace velocity_dism::mcp {

using analysis::Function;
using analysis::Program;
using analysis::Query;
using analysis::StringRef;
using analysis::Xref;
using analysis::XrefKind;

static std::string hex(u64 v) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%llx", (unsigned long long)v);
    return b;
}

static std::string trimmed(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

static std::string asText(const Json& j) {
    if (const std::string* s = j.text()) return trimmed(*s);
    if (const auto n = j.number()) return hex((u64)*n);
    return {};
}

static std::string text(const Json& a, const char* key, const char* otherwise = nullptr) {
    if (const Json* j = a.get(key)) if (std::string s = asText(*j); !s.empty()) return s;
    if (!otherwise) throw Error(std::string("\"") + key + "\" is missing");
    return otherwise;
}

static size_t number(const Json& a, const char* key, size_t otherwise, size_t most) {
    const Json* j = a.get(key);
    if (!j) return otherwise;
    const auto n = j->number();
    if (!n || *n < 0) throw Error(std::string("\"") + key + "\" is not a number from 0 up");
    return std::min((size_t)*n, most);
}

static bool flag(const Json& a, const char* key, bool otherwise) {
    const Json* j = a.get(key);
    return j ? j->flag().value_or(otherwise) : otherwise;
}

static std::optional<Json> listInText(const Json& j) {
    const std::string* s = j.text();
    if (!s || s->find_first_not_of(" \t\r\n") == std::string::npos || !std::strchr("[{", (*s)[s->find_first_not_of(" \t\r\n")])) return std::nullopt;
    std::string ignored;
    return Json::parse(*s, ignored);
}

static std::vector<std::string> split(const std::string& s) {
    std::vector<std::string> out(1);
    int depth = 0;
    for (char c : s) {
        if (c == '<' || c == '(' || c == '[') ++depth;
        if (c == '>' || c == ')' || c == ']') depth = std::max(0, depth - 1);
        if (c == ',' && !depth) out.emplace_back();
        else out.back() += c;
    }
    for (std::string& t : out) t = trimmed(t);
    std::erase(out, "");
    return out;
}

static std::vector<std::string> texts(const Json& a, const char* key) {
    std::vector<std::string> out;
    if (const Json* j = a.get(key)) {
        const auto inside = listInText(*j);
        const Json& v = inside ? *inside : *j;
        if (v.items()) { for (const Json& x : *v.items()) if (std::string s = asText(x); !s.empty()) out.push_back(std::move(s)); }
        else out = split(asText(v));
    }
    if (out.empty()) throw Error(std::string("\"") + key + "\" is missing");
    return out;
}

static std::vector<Json> objects(const Json& a, const char* key, const char* plain) {
    std::vector<Json> out;
    const Json* j = a.get(key);
    if (!j) return out;
    const auto inside = listInText(*j);
    const Json& v = inside ? *inside : *j;
    const auto put = [&](const Json& x) {
        if (x.isObject()) out.push_back(x);
        else if (std::string s = asText(x); !s.empty()) out.push_back(Json().set(plain, std::move(s)));
    };
    if (v.items()) for (const Json& x : *v.items()) put(x);
    else if (v.isObject()) put(v);
    else for (const std::string& s : split(asText(v))) put(s);
    return out;
}

static Json cursor(bool more, size_t next) { return more ? Json().set("next", next) : Json().set("done", true); }

static VA address(const Open& o, const std::string& what) {
    const char* s = what.c_str();
    const bool prefix = what.size() > 2 && s[0] == '0' && (s[1] | 32) == 'x';
    const bool digits = !what.empty() && what.find_first_not_of("0123456789") == std::string::npos;
    std::optional<u64> v;
    char* end = nullptr;
    if (prefix || digits) {
        v = std::strtoull(s, &end, prefix ? 16 : 10);
        if (*end) throw Error("\"" + what + "\" is not a number");
    } else {
        if (const auto va = o.program.resolveName(what)) return *va;
        v = std::strtoull(s, &end, 16);
        if (*end || what.size() < 3) throw Error("There is no \"" + what + "\"");
    }
    if (o.image.vaInImage(*v)) return *v;
    if (*v < o.image.imageSize()) return o.image.rvaToVA(*v);
    throw Error(hex(*v) + " is outside of the program, which goes from " + hex(o.image.imageBase()) + " to " + hex(o.image.imageBase() + o.image.imageSize()));
}

static const Function& function(const Open& o, const std::string& what) {
    const VA va = address(o, what);
    if (const Function* f = o.program.functionContaining(va)) return *f;
    throw Error("There is no function at " + hex(va));
}

static std::string nameOf(const Open& o, VA va) { return unmarked(o.program.refName(va)); }

static u64 sizeOf(const Open& o, const Function& f) {
    const auto& all = o.program.functions();
    const auto next = all.upper_bound(f.entry);
    VA end = f.entry;
    const VA other = next == all.end() ? ~0ull : next->first;
    for (const auto& b : f.blocks) if (b.start >= f.entry && b.start < other) end = std::max(end, std::min(b.end, other));
    return end - f.entry;
}

static Json brief(const Open& o, const Function* f) {
    if (!f) return nullptr;
    return Json().set("addr", hex(f->entry)).set("name", o.program.nameForVA(f->entry)).set("size", hex(sizeOf(o, *f)));
}

static std::string segmentOf(const Open& o, VA va) {
    const std::string s = o.program.where(va);
    const Section* sec = o.image.sectionForVA(va);
    if (sec && !sec->name.empty()) return sec->name;
    if (!sec) return "HEADER";
    char b[16];
    std::snprintf(b, sizeof b, "seg%03zu", (size_t)(sec - o.image.sections().data()));
    return b;
}

static bool isCode(XrefKind k) { return k == XrefKind::Call || k == XrefKind::Jump || k == XrefKind::Branch; }

static const char* kindName(XrefKind k) {
    switch (k) {
        case XrefKind::Call:   return "call";
        case XrefKind::Jump:   return "jump";
        case XrefKind::Branch: return "branch";
        case XrefKind::Read:   return "read";
        case XrefKind::Write:  return "write";
        default:               return "offset";
    }
}

static std::optional<VA> wordAddress(const Open& o, const std::string& w) {
    if (isMarked(w)) return o.image.rvaToVA(markedAt(w));
    if (const auto va = o.program.named(w)) return va;
    const size_t at = w.rfind('_');
    if (at == std::string::npos || w.compare(0, 6, "LABEL_") == 0 || at + 1 == w.size() || w.find_first_not_of("0123456789ABCDEF", at + 1) != std::string::npos) return std::nullopt;
    static const std::unordered_set<std::string> kKinds = {"sub", "loc", "locret", "byte", "word", "dword", "qword", "tbyte", "xmmword", "ymmword", "zmmword", "unk", "off", "flt", "dbl", "stru", "str", "asc"};
    const VA va = std::strtoull(w.c_str() + at + 1, nullptr, 16);
    if (!o.image.vaInImage(va)) return std::nullopt;
    if (!kKinds.count(w.substr(0, at)) && unmarked(o.program.nameForVA(va)) != w && nameOf(o, va) != w) return std::nullopt;
    return unmarked(o.program.nameForVA(va)) == w || nameOf(o, va) == w || o.program.isFunctionStart(va) || w.compare(0, 4, "sub_") != 0 ? std::optional<VA>(va) : std::nullopt;
}

static Json reference(const Open& o, VA va, std::string name = {}) {
    Json r = Json().set("addr", hex(va)).set("name", name.empty() ? nameOf(o, va) : std::move(name));
    if (const auto s = o.program.stringAt(va)) r.set("string", s->text.size() > 200 ? s->text.substr(0, 200) + "..." : s->text);
    return r;
}

static std::vector<VA> targets(const Open& o, const disasm::Disassembler& dis, const disasm::Instruction& in) {
    std::vector<VA> out;
    if (in.hasTarget) out.push_back(in.target);
    ZydisDecodedInstruction d;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (dis.reDecode(in, d, ops)) analysis::forEachDataRef(o.image, in.address, d, ops, [&](VA va, u8) { if (std::find(out.begin(), out.end(), va) == out.end()) out.push_back(va); });
    return out;
}

struct Callee { VA va; std::string name; bool external; };
static std::vector<Callee> calleesOf(const Open& o, const Function& f) {
    std::vector<Callee> out;
    std::set<VA> seen;
    const auto put = [&](VA va) {
        if (!seen.insert(va).second) return;
        const char* import = o.program.importName(va);
        if (import) out.push_back({va, Program::shown(import), true});
        else if (o.program.isFunctionStart(va)) out.push_back({va, o.program.nameForVA(va), false});
    };
    for (const VA va : f.callees) put(va);
    const disasm::Disassembler dis(o.image.bitness());
    for (const auto& in : f.insns)
        if (in.targetIndirect && (in.isCall() || in.isUncondJump()))
            for (const VA va : targets(o, dis, in)) if (o.program.importName(va)) put(va);
    return out;
}

static void check(const Call& c) { if (c.progress.stop.load()) throw Changed{}; }

template <class T, class F>
static std::vector<T> gather(const Open& o, const Call& c, size_t n, size_t grain, size_t most, F&& f, size_t* reached = nullptr) {
    std::vector<T> out;
    size_t at = 0;
    const size_t parts = o.pool.size() * 4;
    while (at < n && out.size() < most && !c.late()) {
        check(c);
        const size_t count = std::min(parts, (n - at + grain - 1) / grain);
        std::vector<std::vector<T>> found(count);
        o.pool.parallelFor(0, count, [&](size_t i) { f(at + i * grain, std::min(n, at + (i + 1) * grain), found[i]); });
        for (auto& part : found) out.insert(out.end(), std::make_move_iterator(part.begin()), std::make_move_iterator(part.end()));
        at = std::min(n, at + count * grain);
    }
    check(c);
    if (reached) *reached = at;
    if (out.size() > most) out.resize(most);
    return out;
}

static std::regex expression(std::string pattern, bool matchCase = false) {
    if (pattern.compare(0, 4, "(?i)") == 0) { pattern.erase(0, 4); matchCase = false; }
    try { return std::regex(pattern, matchCase ? std::regex::ECMAScript | std::regex::optimize : std::regex::ECMAScript | std::regex::optimize | std::regex::icase); }
    catch (const std::regex_error&) { throw Error("\"" + pattern + "\" is not a valid regular expression"); }
}

static bool containsNoCase(const std::string& s, const std::string& what) {
    return std::search(s.begin(), s.end(), what.begin(), what.end(), [](char a, char b) { return std::tolower((unsigned char)a) == std::tolower((unsigned char)b); }) != s.end();
}

class Filter {
public:
    explicit Filter(const std::string& s) : what_(s) {
        if (s.size() > 1 && s[0] == '/' && s.rfind('/') > 0) regex_ = expression(s.substr(1, s.rfind('/') - 1));
        else glob_ = s.find_first_of("*?") != std::string::npos;
    }
    bool all() const { return what_.empty(); }
    bool operator()(const std::string& s) const {
        if (regex_) return std::regex_search(s, *regex_);
        return glob_ ? matches(what_.c_str(), s.c_str()) : containsNoCase(s, what_);
    }

private:
    static bool matches(const char* p, const char* s) {
        const char *star = nullptr, *back = nullptr;
        while (*s) {
            if (*p == '*') { star = p++; back = s; }
            else if (*p == '?' || (*p && std::tolower((unsigned char)*p) == std::tolower((unsigned char)*s))) { ++p; ++s; }
            else if (star) { p = star + 1; s = ++back; }
            else return false;
        }
        while (*p == '*') ++p;
        return !*p;
    }
    std::string what_;
    bool glob_ = false;
    std::optional<std::regex> regex_;
};

struct Tools::Tool {
    std::string name;
    std::function<Json(const Json&, Call&)> run;
};

struct Tools::Impl {
    Host& host;
    std::vector<Tool> tools;
    std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();

    std::mutex mtx;
    u64 stringsOf = 0;
    std::shared_ptr<const std::vector<StringRef>> strings;

    explicit Impl(Host& h) : host(h) {}

    template <class F>
    Json reading(Call& c, F&& f) {
        Json out;
        host.read(c, [&](const Open& o) { out = f(o); });
        return out;
    }
    template <class T, class F>
    Json each(Call& c, const std::vector<T>& items, F&& f) {
        return reading(c, [&](const Open& o) {
            Json out = Json::list();
            for (const T& x : items) { check(c); out.add(f(o, x)); }
            return out;
        });
    }

    std::shared_ptr<const std::vector<StringRef>> stringsIn(const Open& o) {
        const std::lock_guard lock(mtx);
        if (stringsOf != o.id) {
            strings = std::make_shared<const std::vector<StringRef>>(analysis::findStrings(o.program, o.pool));
            stringsOf = o.id;
        }
        return strings;
    }

    Json health(const Json&, Call&) {
        const Host::State s = host.state();
        size_t n = 0;
        { const std::lock_guard lock(mtx); if (strings) n = strings->size(); }
        return Json().set("status", s.open ? "ok" : s.closed)
            .set("uptime_sec", std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count())
            .set("idb_path", s.database).set("module", s.program.substr(s.program.find_last_of("\\/") + 1)).set("input_path", s.program)
            .set("imagebase", s.open ? Json(hex(s.base)) : Json()).set("auto_analysis_ready", s.open && !s.analyzing).set("hexrays_ready", s.open)
            .set("unsaved_changes", s.dirty).set("strings_cache_ready", n != 0).set("strings_cache_size", n);
    }

    static const char* roleOf(const Function& f) {
        if (f.thunk) return "thunk";
        if (f.callees.empty()) return "leaf";
        if (f.callees.size() == 1 && f.insns.size() <= 12) return "wrapper";
        if (!f.switches.empty()) return "dispatcher";
        return f.blocks.size() > 40 ? "complex" : "normal";
    }

    static const char* category(const std::string& name) {
        static const std::pair<const char*, const char*> kWords[] = {
            {"crypt", "crypto"}, {"cipher", "crypto"}, {"hash", "crypto"}, {"sha1", "crypto"}, {"sha256", "crypto"}, {"md5", "crypto"}, {"cert", "crypto"}, {"ssl", "crypto"},
            {"wsa", "network"}, {"socket", "network"}, {"connect", "network"}, {"recv", "network"}, {"internet", "network"}, {"http", "network"}, {"getaddrinfo", "network"}, {"inet_", "network"}, {"url", "network"},
            {"reg", "registry"},
            {"process", "process"}, {"thread", "process"}, {"module", "process"}, {"loadlibrary", "process"}, {"getprocaddress", "process"}, {"virtual", "process"}, {"dlopen", "process"}, {"dlsym", "process"}, {"mach_", "process"},
            {"file", "file_io"}, {"directory", "file_io"}, {"path", "file_io"}, {"fopen", "file_io"}, {"fread", "file_io"}, {"fwrite", "file_io"}, {"folder", "file_io"},
        };
        for (const auto& [word, of] : kWords)
            if (std::strcmp(word, "reg") ? containsNoCase(name, word) : name.compare(0, 3, "Reg") == 0) return of;
        return "other";
    }

    Json survey(const Json& a, Call& c) {
        const bool minimal = text(a, "detail_level", "standard") == "minimal";
        const Host::State s = host.state();
        return reading(c, [&](const Open& o) {
            const auto all = stringsIn(o);
            const auto& fns = o.program.functions();
            size_t named = 0;
            for (const auto& [va, f] : fns) named += o.program.hasName(va) || o.image.symbolForVA(va);
            Json segments = Json::list();
            for (const Section& sec : o.image.sections()) {
                const VA from = o.image.rvaToVA(sec.rva);
                const u32 size = std::max(sec.virtualSize, sec.rawSize);
                segments.add(Json().set("name", segmentOf(o, from)).set("start", hex(from)).set("end", hex(from + size)).set("size", hex(size))
                    .set("permissions", std::string(sec.readable ? "r" : "-") + (sec.writable ? "w" : "-") + (sec.executable ? "x" : "-")));
            }
            Json entries = Json::list();
            if (o.image.entryPoint()) entries.add(Json().set("addr", hex(o.image.entryPoint())).set("name", o.program.nameForVA(o.image.entryPoint())).set("ordinal", 0));
            const auto& exports = o.image.exports();
            for (size_t i = 0; i < exports.size() && i < 50; ++i)
                entries.add(Json().set("addr", exports[i].va ? Json(hex(exports[i].va)) : Json()).set("name", Program::shown(exports[i].name)).set("ordinal", exports[i].ordinal));
            Json out = Json()
                .set("metadata", Json().set("path", s.program).set("module", s.program.substr(s.program.find_last_of("\\/") + 1)).set("arch", o.image.kind())
                    .set("base_address", hex(o.image.imageBase())).set("image_size", hex(o.image.imageSize())).set("debug_info", o.program.debug() != nullptr))
                .set("statistics", Json().set("total_functions", fns.size()).set("named_functions", named).set("unnamed_functions", fns.size() - named)
                    .set("total_strings", all->size()).set("total_imports", o.image.imports().size()).set("total_exports", exports.size()).set("total_segments", o.image.sections().size()))
                .set("segments", std::move(segments)).set("entrypoints", std::move(entries));
            if (minimal) return out;

            const auto& refs = o.program.xrefs();
            const auto most = [&](auto begin, auto end, auto rvaOf) {
                std::vector<std::pair<size_t, decltype(begin)>> top;
                size_t r = 0;
                for (auto it = begin; it != end; ++it) {
                    const u32 rva = rvaOf(*it);
                    while (r < refs.size() && refs[r].to < rva) ++r;
                    size_t n = 0;
                    while (r + n < refs.size() && refs[r + n].to == rva) ++n;
                    if (n) top.push_back({n, it});
                }
                const size_t keep = std::min<size_t>(15, top.size());
                std::partial_sort(top.begin(), top.begin() + keep, top.end(), [&](const auto& x, const auto& y) { return x.first != y.first ? x.first > y.first : rvaOf(*x.second) < rvaOf(*y.second); });
                top.resize(keep);
                return top;
            };
            Json strs = Json::list(), funcs = Json::list();
            for (const auto& [n, it] : most(all->begin(), all->end(), [](const StringRef& x) { return x.rva; }))
                strs.add(Json().set("addr", hex(o.image.rvaToVA(it->rva))).set("string", analysis::stringText(o.image, *it, 200)).set("xref_count", n));
            check(c);
            for (const auto& [n, it] : most(fns.begin(), fns.end(), [&](const auto& x) { return (u32)o.image.vaToRVA(x.first); }))
                funcs.add(Json().set("addr", hex(it->first)).set("name", o.program.nameForVA(it->first)).set("size", sizeOf(o, it->second)).set("xref_count", n)
                    .set("callee_count", it->second.callees.size()).set("type", roleOf(it->second)));
            check(c);
            std::map<std::string, std::pair<size_t, Json>> groups;
            for (const char* g : {"crypto", "network", "file_io", "process", "registry", "other"}) groups[g] = {0, Json::list()};
            for (const auto& i : o.image.imports()) {
                const std::string name = i.byOrdinal ? "#" + std::to_string(i.ordinal) : Program::shown(i.name);
                auto& [n, list] = groups[category(name)];
                if (++n <= 40) list.add(Json().set("addr", hex(i.iatVA)).set("name", name).set("module", i.dll));
            }
            Json imports, counts;
            for (auto& [g, x] : groups) { counts.set(g, x.first); imports.set(g, std::move(x.second)); }
            size_t edges = 0, leaves = 0, roots = 0, r = 0;
            Json top = Json::list();
            for (const auto& [va, f] : fns) {
                edges += f.callees.size();
                leaves += f.callees.empty();
                const u32 rva = (u32)o.image.vaToRVA(va);
                while (r < refs.size() && refs[r].to < rva) ++r;
                bool called = false;
                for (size_t k = r; k < refs.size() && refs[k].to == rva && !called; ++k) called = isCode(refs[k].kind);
                if (!called && ++roots <= 30) top.add(o.program.nameForVA(va));
            }
            return out.set("interesting_strings", std::move(strs)).set("interesting_functions", std::move(funcs))
                .set("imports_by_category", std::move(imports)).set("import_counts", std::move(counts))
                .set("call_graph_summary", Json().set("total_edges", edges).set("root_functions", std::move(top)).set("root_functions_count", roots).set("leaf_functions_count", leaves));
        });
    }

    Json lookup(const Json& a, Call& c) {
        return each(c, texts(a, "queries"), [](const Open& o, const std::string& q) {
            Json r = Json().set("query", q);
            try { r.set("fn", brief(o, &function(o, q))).set("error", nullptr); }
            catch (const Error& e) { r.set("fn", nullptr).set("error", e.what()); }
            return r;
        });
    }

    Json listFunctions(const Json& a, Call& c) {
        auto queries = objects(a, "queries", "filter");
        if (queries.empty()) queries.push_back(a.isObject() ? a : Json::object());
        return each(c, queries, [&](const Open& o, const Json& q) {
            const Filter filter(text(q, "filter", ""));
            const size_t offset = number(q, "offset", 0, SIZE_MAX), count = number(q, "count", 100, SIZE_MAX);
            std::vector<const Function*> all;
            all.reserve(o.program.functionCount());
            for (const auto& [va, f] : o.program.functions()) all.push_back(&f);
            if (!filter.all())
                all = gather<const Function*>(o, c, all.size(), 512, SIZE_MAX, [&](size_t lo, size_t hi, auto& found) {
                    for (size_t i = lo; i < hi; ++i) if (filter(o.program.nameForVA(all[i]->entry))) found.push_back(all[i]);
                });
            Json data = Json::list();
            size_t i = std::min(offset, all.size());
            const size_t end = count && count < all.size() - i ? i + count : all.size();
            for (; i < end; ++i) data.add(brief(o, all[i]));
            return Json().set("data", std::move(data)).set("next_offset", end < all.size() ? Json(end) : Json()).set("total", all.size());
        });
    }

    static std::string pseudocode(const Open& o, const Function& f, Json* refs, Call& c) {
        decomp::Decompiler dec(o.program, &c.progress.stop);
        const std::string marked = dec.decompile(f, o.tweaks(o.image.vaToRVA(f.entry)), nullptr, true);
        if (marked.empty()) throw Changed{};
        if (!refs) return unmarked(marked);
        *refs = Json::list();
        std::set<VA> seen{f.entry};
        std::string out;
        out.reserve(marked.size());
        for (size_t at = 0; at < marked.size();) {
            const size_t e = std::min(marked.find('\n', at), marked.size());
            const Line line(marked.substr(at, e - at));
            for (int i = 0, last = line.note >= 0 ? line.note : (int)line.s.size(); i < last;) {
                int from = i, to = i;
                const std::string w = line.wordAt(i, &from, &to);
                if (!w.empty() && !isQuoted(w)) if (const auto va = wordAddress(o, w); va && seen.insert(*va).second) refs->add(reference(o, *va, line.s.substr(from, to - from)));
                i = std::max(to, i + 1);
            }
            out += line.s;
            if (e < marked.size()) out += '\n';
            at = e + 1;
        }
        return out;
    }

    Json decompile(const Json& a, Call& c) {
        const std::string addr = text(a, "addr");
        return reading(c, [&](const Open& o) {
            const Function& f = function(o, addr);
            Json refs;
            const std::string code = pseudocode(o, f, &refs, c);
            return Json().set("addr", hex(f.entry)).set("name", o.program.nameForVA(f.entry)).set("code", code).set("refs", std::move(refs));
        });
    }

    static std::string instruction(const analysis::AsmPrinter& print, const disasm::Instruction& in) {
        std::string s = unmarked(print.text(in));
        const size_t gap = s.find(' ');
        if (gap != std::string::npos) s.erase(gap + 1, std::min(s.find_first_not_of(' ', gap), s.size()) - gap - 1);
        return trimmed(s);
    }

    Json disassemble(const Json& a, Call& c) {
        const std::string addr = text(a, "addr");
        const size_t offset = number(a, "offset", 0, SIZE_MAX), most = std::max<size_t>(1, number(a, "max_instructions", 1000, 50000));
        const bool total = flag(a, "include_total", false);
        return reading(c, [&](const Open& o) {
            const Function& f = function(o, addr);
            const analysis::AsmPrinter print(o.program);
            const disasm::Disassembler dis(o.image.bitness());
            Json lines = Json::list();
            const size_t from = std::min(offset, f.insns.size()), to = from + std::min(most, f.insns.size() - from);
            for (size_t i = from; i < to; ++i) {
                const auto& in = f.insns[i];
                Json l = Json().set("addr", hex(in.address)).set("instruction", instruction(print, in));
                if (in.address == f.entry) l.set("label", o.program.nameForVA(f.entry));
                else if (const auto* b = f.block(in.address); b && b->label)
                    l.set("label", nameOf(o, in.address));
                if (const std::string* note = o.program.comment(in.address)) l.set("comment", *note);
                if (const auto to2 = targets(o, dis, in); !to2.empty()) {
                    Json refs = Json::list();
                    for (const VA va : to2) refs.add(reference(o, va));
                    l.set("refs", std::move(refs));
                }
                lines.add(std::move(l));
            }
            Json out = Json().set("addr", hex(f.entry))
                .set("asm", Json().set("name", o.program.nameForVA(f.entry)).set("start_ea", hex(f.entry)).set("segment", segmentOf(o, f.entry)).set("lines", std::move(lines)))
                .set("instruction_count", to - from);
            if (total) out.set("total_instructions", f.insns.size());
            return out.set("cursor", cursor(to < f.insns.size(), to));
        });
    }

    Json xrefsTo(const Json& a, Call& c) {
        const size_t limit = number(a, "limit", 100, 1000);
        return each(c, texts(a, "addrs"), [&](const Open& o, const std::string& q) {
            Json r = Json().set("addr", q);
            try {
                const auto all = o.program.xrefsTo(address(o, q));
                Json list = Json::list();
                for (size_t i = 0; i < all.size() && i < limit; ++i)
                    list.add(Json().set("addr", hex(all[i].from)).set("type", isCode(all[i].kind) ? "code" : "data").set("kind", kindName(all[i].kind)).set("fn", brief(o, o.program.functionContaining(all[i].from))));
                r.set("xrefs", std::move(list)).set("more", all.size() > limit).set("xref_count", all.size());
            } catch (const Error& e) { r.set("xrefs", nullptr).set("error", e.what()); }
            return r;
        });
    }

    static Json calleeList(const std::vector<Callee>& all, size_t limit) {
        Json list = Json::list();
        for (size_t i = 0; i < all.size() && i < limit; ++i) list.add(Json().set("addr", hex(all[i].va)).set("name", all[i].name).set("type", all[i].external ? "external" : "internal"));
        return list;
    }

    Json callees(const Json& a, Call& c) {
        const size_t limit = number(a, "limit", 200, 500);
        return each(c, texts(a, "addrs"), [&](const Open& o, const std::string& q) {
            Json r = Json().set("addr", q);
            try {
                const auto all = calleesOf(o, function(o, q));
                r.set("callees", calleeList(all, limit)).set("more", all.size() > limit);
            } catch (const Error& e) { r.set("callees", nullptr).set("error", e.what()); }
            return r;
        });
    }

    static std::vector<const Function*> callersOf(const Open& o, const Function& f) {
        std::vector<const Function*> out;
        std::set<VA> seen;
        for (const Xref& x : o.program.xrefsTo(f.entry))
            if (isCode(x.kind)) if (const Function* by = o.program.functionContaining(x.from); by && by != &f && seen.insert(by->entry).second) out.push_back(by);
        return out;
    }

    Json callgraph(const Json& a, Call& c) {
        const size_t depth = number(a, "max_depth", 5, 1000), nodes = number(a, "max_nodes", 1000, 100000), edges = number(a, "max_edges", 5000, 200000), each_ = number(a, "max_edges_per_func", 200, 5000);
        return each(c, texts(a, "roots"), [&](const Open& o, const std::string& q) {
            Json r = Json().set("root", q);
            try {
                std::vector<std::pair<const Function*, size_t>> queue{{&function(o, q), 0}};
                std::set<VA> seen{queue[0].first->entry};
                Json ns = Json::list(), es = Json::list();
                size_t count = 0;
                bool capped = false;
                const char* limit = nullptr;
                for (size_t i = 0; i < queue.size(); ++i) {
                    const auto [f, d] = queue[i];
                    if (i % 256 == 0) check(c);
                    ns.add(Json().set("addr", hex(f->entry)).set("name", o.program.nameForVA(f->entry)).set("depth", d));
                    size_t own = 0;
                    if (d < depth) for (const VA to : f->callees) {
                        const Function* g = o.program.function(to);
                        if (!g) continue;
                        if (own++ >= each_) { capped = true; break; }
                        if (count >= edges) { limit = "edges"; break; }
                        if (!seen.count(to)) {
                            if (seen.size() >= nodes) { limit = "nodes"; continue; }
                            seen.insert(to);
                            queue.push_back({g, d + 1});
                        }
                        es.add(Json().set("from", hex(f->entry)).set("to", hex(to)).set("type", "call"));
                        ++count;
                    }
                }
                r.set("nodes", std::move(ns)).set("edges", std::move(es)).set("max_depth", depth).set("truncated", limit != nullptr).set("limit_reason", limit ? Json(limit) : Json()).set("per_func_capped", capped);
            } catch (const Error& e) { r.set("nodes", Json::list()).set("edges", Json::list()).set("error", e.what()); }
            return r;
        });
    }

    Json blocks(const Json& a, Call& c) {
        const size_t offset = number(a, "offset", 0, SIZE_MAX), most = number(a, "max_blocks", 1000, 10000);
        return each(c, texts(a, "addrs"), [&](const Open& o, const std::string& q) {
            Json r = Json().set("addr", q);
            try {
                const Function& f = function(o, q);
                Json list = Json::list();
                const size_t from = std::min(offset, f.blocks.size()), to = from + std::min(most, f.blocks.size() - from);
                const auto addresses = [](std::span<const VA> v) { Json l = Json::list(); for (VA x : v) l.add(hex(x)); return l; };
                for (size_t i = from; i < to; ++i) {
                    const auto& b = f.blocks[i];
                    const int type = b.term == disasm::FlowKind::Return ? 2 : b.term == disasm::FlowKind::Jump && b.succs.empty() ? 1 : 0;
                    list.add(Json().set("start", hex(b.start)).set("end", hex(b.end)).set("size", b.end - b.start).set("type", type).set("successors", addresses(b.succs)).set("predecessors", addresses(b.preds)));
                }
                r.set("blocks", std::move(list)).set("count", to - from).set("total_blocks", f.blocks.size()).set("cursor", cursor(to < f.blocks.size(), to));
            } catch (const Error& e) { r.set("blocks", Json::list()).set("error", e.what()); }
            return r;
        });
    }

    Json analyze(const Json& a, Call& c) {
        const std::string addr = text(a, "addr");
        const bool withAsm = flag(a, "include_asm", false);
        return reading(c, [&](const Open& o) {
            const Function& f = function(o, addr);
            Json refs;
            const std::string code = pseudocode(o, f, &refs, c);
            std::string prototype;
            for (size_t at = 0; at < code.size() && prototype.empty();) {
                const size_t e = std::min(code.find('\n', at), code.size());
                if (code.compare(at, 2, "//") != 0) prototype = trimmed(code.substr(at, e - at));
                at = e + 1;
            }
            const disasm::Disassembler dis(o.image.bitness());
            const analysis::AsmPrinter print(o.program);
            std::string assembly;
            Json strs = Json::list(), constants = Json::list();
            std::set<VA> seenStrings;
            std::set<u64> seenValues;
            for (const auto& in : f.insns) {
                if (withAsm) assembly += hex(in.address) + "  " + instruction(print, in) + "\n";
                for (const VA va : targets(o, dis, in))
                    if (const auto s = o.program.stringAt(va); s && seenStrings.insert(va).second) strs.add(s->text.substr(0, 200));
                ZydisDecodedInstruction d;
                ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
                if (!dis.reDecode(in, d, ops)) continue;
                for (int i = 0; i < d.operand_count_visible; ++i)
                    if (const auto& op = ops[i]; op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op.imm.is_relative && !analysis::immTarget(o.image, in.address, d, op)) {
                        const u64 v = d.operand_width < 64 ? op.imm.value.u & ((1ull << d.operand_width) - 1) : op.imm.value.u;
                        const bool small = v < 0x100 || (d.operand_width >= 8 && ~v << (64 - d.operand_width) >> (64 - d.operand_width) < 0x100);
                        if (!small && in.mnemonic != ZYDIS_MNEMONIC_RET && seenValues.size() < 60 && seenValues.insert(v).second) constants.add(Json().set("value", hex(v)).set("addr", hex(in.address)));
                    }
            }
            Json callers = Json::list(), called = Json::list();
            for (const Function* by : callersOf(o, f)) { if (callers.items()->size() == 100) break; callers.add(o.program.nameForVA(by->entry)); }
            for (const Callee& x : calleesOf(o, f)) called.add(x.name);
            size_t edges = 0;
            for (const auto& b : f.blocks) edges += b.succs.size();
            const auto to = o.program.xrefsTo(f.entry);
            Json out = Json().set("addr", hex(f.entry)).set("name", o.program.nameForVA(f.entry)).set("prototype", prototype).set("size", sizeOf(o, f)).set("decompiled", code).set("refs", std::move(refs));
            if (withAsm) out.set("assembly", assembly);
            Json xrefs = Json::list();
            for (size_t i = 0; i < to.size() && i < 50; ++i) xrefs.add(Json().set("addr", hex(to[i].from)).set("type", isCode(to[i].kind) ? "code" : "data").set("from", o.program.where(to[i].from)));
            return out.set("strings", std::move(strs)).set("constants", std::move(constants)).set("callees", std::move(called)).set("callers", std::move(callers))
                .set("xrefs", Json().set("to", std::move(xrefs)).set("to_count", to.size()))
                .set("basic_blocks", Json().set("count", f.blocks.size()).set("cyclomatic_complexity", edges + 2 > f.blocks.size() ? edges + 2 - f.blocks.size() : 1));
        });
    }

    Json imports(const Json& a, Call& c) {
        const size_t offset = number(a, "offset", 0, SIZE_MAX), count = number(a, "count", 100, SIZE_MAX);
        const Filter filter(text(a, "filter", ""));
        return reading(c, [&](const Open& o) {
            std::vector<std::pair<const ImportedSymbol*, std::string>> all;
            for (const auto& i : o.image.imports()) {
                std::string name = i.byOrdinal ? "#" + std::to_string(i.ordinal) : Program::shown(i.name);
                if (filter.all() || filter(name) || filter(i.dll)) all.push_back({&i, std::move(name)});
            }
            Json data = Json::list();
            const size_t from = std::min(offset, all.size()), to = count && count < all.size() - from ? from + count : all.size();
            for (size_t i = from; i < to; ++i) data.add(Json().set("addr", hex(all[i].first->iatVA)).set("imported_name", all[i].second).set("module", all[i].first->dll));
            return Json().set("data", std::move(data)).set("next_offset", to < all.size() ? Json(to) : Json()).set("total", all.size());
        });
    }

    Json exports(const Json& a, Call& c) {
        const size_t offset = number(a, "offset", 0, SIZE_MAX), count = number(a, "count", 100, SIZE_MAX);
        const Filter filter(text(a, "filter", ""));
        return reading(c, [&](const Open& o) {
            std::vector<std::pair<const ExportedSymbol*, std::string>> all;
            for (const auto& e : o.image.exports()) {
                std::string name = e.name.empty() ? "#" + std::to_string(e.ordinal) : Program::shown(e.name);
                if (filter.all() || filter(name)) all.push_back({&e, std::move(name)});
            }
            Json data = Json::list();
            const size_t from = std::min(offset, all.size()), to = count && count < all.size() - from ? from + count : all.size();
            for (size_t i = from; i < to; ++i) {
                Json e = Json().set("addr", all[i].first->va ? Json(hex(all[i].first->va)) : Json()).set("name", all[i].second).set("ordinal", all[i].first->ordinal);
                if (all[i].first->isForwarder) e.set("forwarder", all[i].first->forwarder);
                data.add(std::move(e));
            }
            return Json().set("data", std::move(data)).set("next_offset", to < all.size() ? Json(to) : Json()).set("total", all.size());
        });
    }

    Json globals(const Json& a, Call& c) {
        auto queries = objects(a, "queries", "filter");
        if (queries.empty()) queries.push_back(a.isObject() ? a : Json::object());
        return each(c, queries, [&](const Open& o, const Json& q) {
            const Filter filter(text(q, "filter", ""));
            const size_t offset = number(q, "offset", 0, SIZE_MAX), count = number(q, "count", 100, SIZE_MAX);
            const auto& items = o.program.dataItems();
            std::vector<u32> all;
            if (filter.all()) for (const auto& d : items) all.push_back(d.rva);
            else all = gather<u32>(o, c, items.size(), 1024, SIZE_MAX, [&](size_t lo, size_t hi, auto& found) {
                for (size_t i = lo; i < hi; ++i) if (filter(nameOf(o, o.image.rvaToVA(items[i].rva)))) found.push_back(items[i].rva);
            });
            Json data = Json::list();
            const size_t from = std::min(offset, all.size()), to = count && count < all.size() - from ? from + count : all.size();
            for (size_t i = from; i < to; ++i) data.add(Json().set("addr", hex(o.image.rvaToVA(all[i]))).set("name", nameOf(o, o.image.rvaToVA(all[i]))));
            return Json().set("data", std::move(data)).set("next_offset", to < all.size() ? Json(to) : Json()).set("total", all.size());
        });
    }

    static std::string bytesOf(const Open& o, VA va, size_t n) {
        const u8* p = o.image.ptrFromVA(va);
        std::string s;
        for (size_t i = 0; i < n; ++i) { char b[8]; std::snprintf(b, sizeof b, i ? " 0x%x" : "0x%x", p[i]); s += b; }
        return s;
    }

    Json getBytes(const Json& a, Call& c) {
        auto regions = objects(a, "regions", "addr");
        if (regions.empty()) regions.push_back(a);
        return each(c, regions, [](const Open& o, const Json& q) {
            Json r = Json().set("addr", text(q, "addr", ""));
            try {
                const VA va = address(o, text(q, "addr"));
                const size_t n = number(q, "size", 16, SIZE_MAX);
                if (!n || n > 0x10000) throw Error("The size has to be from 1 to 65536");
                if (!o.image.vaInImage(va, n)) throw Error("The program ends before that");
                r.set("data", bytesOf(o, va, n));
            } catch (const Error& e) { r.set("data", nullptr).set("error", e.what()); }
            return r;
        });
    }

    Json getInt(const Json& a, Call& c) {
        auto queries = objects(a, "queries", "addr");
        if (queries.empty()) queries.push_back(a);
        return each(c, queries, [](const Open& o, const Json& q) {
            std::string ty = text(q, "ty", "u32");
            Json r = Json().set("addr", text(q, "addr", ""));
            try {
                static const std::regex shape("([iu])(8|16|32|64)(le|be)?");
                std::smatch m;
                if (!std::regex_match(ty, m, shape)) throw Error("\"" + ty + "\" is not a type like u32, i8 or u16be");
                const int bits = std::stoi(m[2]);
                const bool big = m[3] == "be";
                if (bits > 8 && !m[3].matched) ty += "le";
                u8 b[8] = {};
                if (!o.image.readBytes(address(o, text(q, "addr")), b, bits / 8)) throw Error("The program ends before that");
                if (big) std::reverse(b, b + bits / 8);
                u64 v = 0;
                std::memcpy(&v, b, 8);
                r.set("ty", ty).set("value", m[1] == "i" ? Json((i64)(v << (64 - bits)) >> (64 - bits)) : Json(v));
            } catch (const Error& e) { r.set("ty", ty).set("value", nullptr).set("error", e.what()); }
            return r;
        });
    }

    Json getString(const Json& a, Call& c) {
        return each(c, texts(a, "addrs"), [](const Open& o, const std::string& q) {
            Json r = Json().set("addr", q);
            try {
                const VA va = address(o, q);
                for (const size_t least : {4, 2, 1})
                    if (const auto s = o.program.stringAt(va, least)) return r.set("value", s->text);
                std::string s;
                for (VA at = va; s.size() < 0x10000 && o.image.vaInImage(at); ++at) { const char b = (char)*o.image.ptrFromVA(at); if (!b) return r.set("value", s); s += b; }
                throw Error("There is no string");
            } catch (const Error& e) { r.set("value", nullptr).set("error", e.what()); }
            return r;
        });
    }

    Json globalValue(const Json& a, Call& c) {
        return each(c, texts(a, "queries"), [](const Open& o, const std::string& q) {
            Json r = Json().set("query", q);
            try {
                const VA va = address(o, q);
                int w = o.program.dataWidth(va);
                if (w <= 1) if (const auto s = o.program.stringAt(va)) return r.set("value", "\"" + s->text + "\"");
                if (!w) w = o.image.is64() ? 8 : 4;
                if (!o.image.vaInImage(va, w)) throw Error("The program ends before that");
                u64 v = 0;
                if (w <= 8) { std::memcpy(&v, o.image.ptrFromVA(va), w); r.set("value", hex(v)); }
                else r.set("value", bytesOf(o, va, w));
            } catch (const Error& e) { r.set("value", nullptr).set("error", e.what()); }
            return r;
        });
    }

    Json findRegex(const Json& a, Call& c) {
        const std::regex want = expression(text(a, "pattern"));
        const size_t limit = std::max<size_t>(1, number(a, "limit", 30, 500)), offset = number(a, "offset", 0, SIZE_MAX / 2);
        return reading(c, [&](const Open& o) {
            const auto all = stringsIn(o);
            const auto found = gather<u32>(o, c, all->size(), 1024, offset + limit + 1, [&](size_t lo, size_t hi, auto& to) {
                for (size_t i = lo; i < hi; ++i) if (std::regex_search(analysis::stringText(o.image, (*all)[i], 2048), want)) to.push_back((u32)i);
            });
            Json list = Json::list();
            size_t n = 0;
            for (size_t i = offset; i < found.size() && n < limit; ++i, ++n) list.add(Json().set("addr", hex(o.image.rvaToVA((*all)[found[i]].rva))).set("string", analysis::stringText(o.image, (*all)[found[i]], 1000)));
            return Json().set("n", n).set("matches", std::move(list)).set("cursor", cursor(found.size() > offset + limit, offset + limit));
        });
    }

    static Query bytes(const std::string& pattern) {
        Query q;
        if (const std::string why = analysis::parseBytes(pattern, false, q); !why.empty()) throw Error(why);
        return q;
    }

    Json findBytes(const Json& a, Call& c) {
        const size_t limit = std::max<size_t>(1, number(a, "limit", 1000, 10000)), offset = number(a, "offset", 0, SIZE_MAX / 2);
        const Json* p = a.get("patterns");
        std::vector<std::string> patterns;
        if (p && p->text() && !listInText(*p)) patterns.push_back(*p->text());
        else patterns = texts(a, "patterns");
        return each(c, patterns, [&](const Open& o, const std::string& pattern) {
            Json r = Json().set("pattern", pattern);
            try {
                const auto hits = analysis::Search(o.program, o.listing, o.pool).all(bytes(pattern), offset + limit + 1, c.progress);
                check(c);
                Json list = Json::list();
                size_t n = 0;
                for (size_t i = offset; i < hits.size() && n < limit; ++i, ++n) list.add(hex(o.image.rvaToVA(hits[i].rva)));
                r.set("matches", std::move(list)).set("n", n).set("cursor", cursor(hits.size() > offset + limit, offset + limit));
            } catch (const Error& e) { r.set("matches", Json::list()).set("n", 0).set("cursor", cursor(false, 0)).set("error", e.what()); }
            return r;
        });
    }

    Json find(const Json& a, Call& c) {
        const std::string type = text(a, "type");
        const size_t limit = std::max<size_t>(1, number(a, "limit", 1000, 10000)), offset = number(a, "offset", 0, SIZE_MAX / 2);
        if (type != "string" && type != "immediate" && type != "data_ref" && type != "code_ref") throw Error("\"type\" is string, immediate, data_ref or code_ref");
        return each(c, texts(a, "targets"), [&](const Open& o, const std::string& target) {
            Json r = Json().set("query", target);
            try {
                std::vector<VA> found;
                if (type == "string") {
                    const auto all = stringsIn(o);
                    for (const u32 i : analysis::filterStrings(o.image, *all, target)) found.push_back(o.image.rvaToVA((*all)[i].rva));
                } else if (type == "immediate") {
                    Query q;
                    q.kind = Query::Kind::Value;
                    q.offsets = q.data = false;
                    if (!analysis::parseValue(target, target.find_first_not_of("-0123456789") == std::string::npos, q.value)) throw Error("\"" + target + "\" is not a number");
                    for (const auto& h : analysis::Search(o.program, o.listing, o.pool).all(q, offset + limit + 1, c.progress)) found.push_back(o.image.rvaToVA(h.rva));
                    check(c);
                } else for (const Xref& x : o.program.xrefsTo(address(o, target))) if (isCode(x.kind) == (type == "code_ref")) found.push_back(x.from);
                Json list = Json::list();
                size_t n = 0;
                for (size_t i = offset; i < found.size() && n < limit; ++i, ++n) list.add(hex(found[i]));
                r.set("matches", std::move(list)).set("count", n).set("cursor", cursor(found.size() > offset + limit, offset + limit)).set("error", nullptr);
            } catch (const Error& e) { r.set("matches", Json::list()).set("count", 0).set("cursor", cursor(false, 0)).set("error", e.what()); }
            return r;
        });
    }

    Json searchText(const Json& a, Call& c) {
        Query q;
        q.kind = Query::Kind::Text;
        q.text = text(a, "pattern");
        q.regex = flag(a, "regex", false);
        q.matchCase = flag(a, "case_sensitive", false);
        const size_t limit = std::max<size_t>(1, number(a, "limit", 30, 500));
        const std::string start = text(a, "start", ""), end = text(a, "end", "");
        const bool codeOnly = flag(a, "code_only", true);
        std::optional<analysis::TextMatcher> match;
        try { match.emplace(q); } catch (const std::regex_error&) { throw Error("\"" + q.text + "\" is not a valid regular expression"); }
        return reading(c, [&](const Open& o) {
            const analysis::Listing& list = o.listing;
            const i64 first = start.empty() ? 0 : std::max<i64>(0, list.itemRow(address(o, start)));
            i64 last = list.rowCount();
            if (!end.empty()) if (const i64 r = list.rowForVA(address(o, end)); r >= 0) last = r;
            std::vector<const Section*> secs;
            for (const Section& s : o.image.sections()) if (list.rowForVA(o.image.rvaToVA(s.rva)) >= 0) secs.push_back(&s);
            std::sort(secs.begin(), secs.end(), [](const Section* x, const Section* y) { return x->rva < y->rva; });
            std::vector<i64> hits;
            std::optional<i64> stopped;
            for (size_t i = 0; i < secs.size() && hits.size() <= limit && !stopped; ++i) {
                if (codeOnly && !secs[i]->executable) continue;
                const i64 lo = std::max(first, list.rowForVA(o.image.rvaToVA(secs[i]->rva)));
                const i64 hi = std::min(last, i + 1 < secs.size() ? list.rowForVA(o.image.rvaToVA(secs[i + 1]->rva)) : list.rowCount());
                if (lo >= hi) continue;
                size_t reached = 0;
                const auto more = gather<i64>(o, c, (size_t)(hi - lo), 2048, limit + 1 - hits.size(), [&](size_t x, size_t y, auto& to) {
                    for (i64 r = lo + (i64)x; r < lo + (i64)y; ++r) {
                        const std::string s = list.row(r);
                        if (const size_t at = analysis::Listing::textFrom(s); at && match->find(s, at)) to.push_back(r);
                    }
                }, &reached);
                hits.insert(hits.end(), more.begin(), more.end());
                if (hits.size() <= limit && lo + (i64)reached < hi) stopped = lo + (i64)reached;
            }
            Json out = Json::list();
            size_t n = 0;
            for (size_t i = 0; i < hits.size() && i < limit; ++i, ++n) {
                const std::string s = list.row(hits[i]);
                const VA va = list.addressOf(hits[i]).value_or(0);
                Json h = Json().set("addr", hex(va));
                if (const Function* f = o.program.functionContaining(va)) h.set("function", o.program.nameForVA(f->entry));
                out.add(h.set("segment", segmentOf(o, va)).set("matches", Json().add(Json().set("kind", "disasm").set("text", trimmed(s.substr(analysis::Listing::textFrom(s)))))));
            }
            const auto next = hits.size() > limit ? std::optional<i64>(hits[limit]) : stopped;
            Json to = next ? Json().set("next", hex(list.addressOf(*next).value_or(0))) : Json().set("done", true);
            if (stopped && hits.size() <= limit) to.set("cancelled", true);
            return Json().set("n", n).set("hits", std::move(out)).set("cursor", std::move(to));
        });
    }

    Json signature(const Json& a, Call& c) {
        const std::string format = text(a, "format", "ida");
        if (format != "ida" && format != "x64dbg" && format != "mask") throw Error("\"format\" is ida, x64dbg or mask");
        const bool open = flag(a, "wildcard_operands", true);
        const size_t longest = std::min<size_t>(1000, number(a, "max_length", 1000, 1000));
        return each(c, texts(a, "addrs"), [&](const Open& o, const std::string& target) {
            Json r = Json().set("query", target);
            try {
                const VA from = address(o, target);
                const u32 at = (u32)o.image.vaToRVA(from);
                const u8* mem = o.image.imageData();
                const Section* sec = o.image.sectionForVA(from);
                const u64 end = sec ? sec->rva + (sec->virtualSize ? std::min<u64>(sec->virtualSize, sec->rawSize) : sec->rawSize) : 0;
                const size_t left = end > at ? static_cast<size_t>(end - at) : 0;
                const disasm::Disassembler dis(o.image.bitness());
                Query q;
                q.kind = Query::Kind::Bytes;
                std::vector<u32> others;
                bool scanned = false, alone = false;
                size_t fixed = 0;
                for (size_t n = 0; n < longest && !alone;) {
                    disasm::Instruction in;
                    ZydisDecodedInstruction d;
                    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
                    if (n && n >= left) throw Error("Everything up to the end of the segment is somewhere else as well");
                    if (n >= left || !dis.decode(from + n, mem + at + n, left - n, in, d, ops)) throw Error("There is no code at " + hex(from + n));
                    std::vector<bool> loose(in.length);
                    const auto loosen = [&](size_t where, size_t bits) { if (bits >= 32) for (size_t k = 0; k < bits / 8 && where + k < loose.size(); ++k) loose[where + k] = true; };
                    if (open) {
                        loosen(d.raw.disp.offset, d.raw.disp.size);
                        for (const auto& imm : d.raw.imm) loosen(imm.offset, imm.size);
                    }
                    for (size_t k = 0; k < in.length && !alone; ++k) {
                        const u8 b = mem[at + n + k];
                        q.bytes.push_back(loose[k] ? 0 : b);
                        q.mask.push_back(loose[k] ? 0 : 0xFF);
                        if (loose[k]) continue;
                        ++fixed;
                        const size_t p = n + k;
                        if (scanned) std::erase_if(others, [&](u32 x) { return x + p >= o.image.imageSize() || mem[x + p] != b; });
                        else if (fixed >= 4) {
                            for (const auto& h : analysis::Search(o.program, o.listing, o.pool).all(q, 8000000, c.progress)) if (h.rva != at) others.push_back(h.rva);
                            scanned = true;
                        }
                        alone = scanned && others.empty();
                    }
                    n += in.length;
                    check(c);
                }
                if (!alone) throw Error("The first " + std::to_string(longest) + " bytes are somewhere else as well");
                std::string s, mask;
                for (size_t i = 0; i < q.bytes.size(); ++i) {
                    char b[8];
                    std::snprintf(b, sizeof b, format == "mask" ? "\\x%02X" : "%02X", q.bytes[i]);
                    if (format == "mask") { s += b; mask += q.mask[i] ? 'x' : '?'; continue; }
                    if (i) s += ' ';
                    s += q.mask[i] ? b : format == "ida" ? "?" : "??";
                }
                r.set("addr", hex(from)).set("signature", format == "mask" ? s + " " + mask : s).set("format", format).set("unique", true);
            } catch (const Error& e) { r.set("signature", nullptr).set("format", format).set("error", e.what()); }
            return r;
        });
    }

    Json convert(const Json& a, Call&) {
        Json out = Json::list();
        auto inputs = objects(a, "inputs", "text");
        if (inputs.empty()) throw Error("\"inputs\" is missing");
        for (const Json& q : inputs) {
            const std::string s = text(q, "text", "");
            Json r = Json().set("input", s);
            u64 v = 0;
            bool ok = false;
            if (s.size() > 2 && s[0] == '0' && (s[1] | 32) == 'b' && s.find_first_not_of("01", 2) == std::string::npos && s.size() <= 66) { ok = true; for (size_t i = 2; i < s.size(); ++i) v = v << 1 | (u64)(s[i] - '0'); }
            else ok = analysis::parseValue(s, s.find_first_not_of("-0123456789") == std::string::npos, v);
            size_t size = number(q, "size", 0, 8);
            if (!ok) { out.add(r.set("result", nullptr).set("error", "\"" + s + "\" is not a number")); continue; }
            const bool minus = !s.empty() && s[0] == '-';
            if (!size) for (size = 1; size < 8 && !analysis::sameValue(v, v, (int)size * 8); size *= 2) {}
            if (size < 8) v &= (1ull << size * 8) - 1;
            std::string bytes, ascii, binary;
            bool printable = true;
            for (size_t i = 0; i < size; ++i) {
                const u8 b = (u8)(v >> i * 8);
                char t[8];
                std::snprintf(t, sizeof t, i ? " %02x" : "%02x", b);
                bytes += t;
                if (b >= 0x20 && b < 0x7F) ascii += (char)b;
                else if (b || ascii.empty()) printable = false;
            }
            for (u64 x = v; x; x >>= 1) binary.insert(binary.begin(), (char)('0' + (x & 1)));
            const i64 with = size == 8 ? (i64)v : (i64)(v << (64 - size * 8)) >> (64 - size * 8);
            out.add(r.set("result", Json().set("decimal", minus ? std::to_string(with) : std::to_string(v)).set("signed", std::to_string(with)).set("hexadecimal", hex(v)).set("bytes", bytes)
                .set("ascii", printable && !ascii.empty() ? Json(ascii) : Json()).set("binary", "0b" + (binary.empty() ? std::string("0") : binary))).set("error", nullptr));
        }
        return out;
    }

    Json setComments(const Json& a, Call& c) {
        struct Item { std::string at, text, why; VA va = 0; };
        std::vector<Item> items;
        for (const Json& x : objects(a, "items", "addr")) items.push_back({text(x, "addr", ""), text(x, "comment", ""), {}, 0});
        if (items.empty()) throw Error("\"items\" needs [{addr, comment}]");
        reading(c, [&](const Open& o) {
            for (Item& i : items) {
                i.why.clear();
                try { i.va = address(o, i.at); if (!o.image.vaInImage(i.va)) throw Error(i.at + " is not in the program"); } catch (const Error& e) { i.why = e.what(); }
            }
            return Json();
        });
        std::vector<std::pair<VA, std::string>> good;
        for (const Item& i : items) if (i.why.empty()) good.push_back({i.va, i.text});
        if (!good.empty()) host.comment(good);
        Json out = Json::list();
        for (const Item& i : items) {
            Json r = Json().set("addr", i.va ? hex(i.va) : i.at).set("comment", i.text);
            if (!i.why.empty()) r.set("error", i.why); else r.set("ok", true);
            out.add(std::move(r));
        }
        return Json().set("result", std::move(out));
    }

    Json rename(const Json& a, Call& c) {
        std::optional<Json> inside;
        const Json* batch = a.get("batch");
        if (batch) inside = listInText(*batch);
        const Json& b = inside ? *inside : batch ? *batch : a;
        const bool dry = flag(b, "dry_run", false);
        enum Kind { kFunc, kData, kLocal };
        struct Item { Kind kind; std::string at, name; VA va = 0; std::string was, why, variable; bool own = false; };
        std::vector<Item> items;
        for (const Json& f : objects(b, "func", "addr")) items.push_back({kFunc, text(f, "addr", ""), text(f, "name", "")});
        for (const char* key : {"data", "global"}) for (const Json& d : objects(b, key, "old")) items.push_back({kData, text(d, "old", text(d, "addr", "").c_str()), text(d, "new", text(d, "name", "").c_str())});
        for (const char* key : {"local", "stack"}) for (const Json& v : objects(b, key, "old")) {
            Item i{kLocal, text(v, "func_addr", text(v, "func", text(v, "addr", "").c_str()).c_str()), text(v, "new", text(v, "name", "").c_str())};
            i.was = text(v, "old", "");
            items.push_back(std::move(i));
        }
        if (items.empty()) throw Error("\"batch\" needs func: [{addr, name}], data: [{old, new}] or local: [{func_addr, old, new}]");
        reading(c, [&](const Open& o) {
            std::map<VA, std::vector<decomp::Variable>> variables;
            for (Item& i : items) {
                i.why.clear();
                try {
                    if (i.at.empty()) throw Error(i.kind == kFunc ? "\"addr\" is missing" : i.kind == kLocal ? "\"func_addr\" is missing" : "\"old\" is missing");
                    if (i.kind == kLocal) {
                        if (i.was.empty()) throw Error("\"old\" is missing");
                        const Function& f = function(o, i.at);
                        i.va = f.entry;
                        const auto [it, fresh] = variables.try_emplace(f.entry);
                        if (fresh) {
                            decomp::Details d;
                            if (decomp::Decompiler(o.program, &c.progress.stop).decompile(f, o.tweaks(o.image.vaToRVA(f.entry)), &d).empty()) throw Changed{};
                            it->second = std::move(d.vars);
                        }
                        auto& all = it->second;
                        auto v = std::find_if(all.begin(), all.end(), [&](const auto& x) { return x.shown == i.was; });
                        if (v == all.end()) v = std::find_if(all.begin(), all.end(), [&](const auto& x) { return x.own == i.was; });
                        if (v == all.end()) throw Error(nameOf(o, f.entry) + " has no variable " + i.was);
                        if (const std::string why = decomp::variableProblem(o.program, all, v->key, i.name); !why.empty()) throw Error(why);
                        i.variable = v->key;
                        i.own = i.name == v->own;
                        v->shown = i.name.empty() ? v->own : i.name;
                        continue;
                    }
                    i.va = i.kind == kFunc ? function(o, i.at).entry : address(o, i.at);
                    i.was = nameOf(o, i.va);
                    if (dry && !i.name.empty()) if (const auto used = o.program.resolveName(i.name); used && *used != i.va) throw Error(i.name + " is already used at " + hex(*used));
                } catch (const Error& e) { i.why = e.what(); }
            }
            return Json();
        });
        if (!dry) {
            std::vector<Host::Name> names;
            std::vector<Item*> of;
            for (Item& i : items) if (i.why.empty()) { names.push_back({i.va, i.own ? "" : i.name, i.variable}); of.push_back(&i); }
            if (!names.empty()) { const auto why = host.rename(names); for (size_t i = 0; i < of.size(); ++i) of[i]->why = why[i]; }
        }
        Json func = Json::list(), data = Json::list(), local = Json::list();
        size_t failed = 0;
        for (const Item& i : items) {
            Json r = Json().set(i.kind == kLocal ? "func_addr" : "addr", i.va ? hex(i.va) : i.at).set("old", i.was).set(i.kind == kFunc ? "name" : "new", i.name);
            if (!i.why.empty()) { r.set("error", i.why); ++failed; }
            if (dry) r.set("dry_run", true);
            (i.kind == kFunc ? func : i.kind == kData ? data : local).add(std::move(r));
        }
        Json out;
        if (!func.items()->empty()) out.set("func", std::move(func));
        if (!data.items()->empty()) out.set("data", std::move(data));
        if (!local.items()->empty()) out.set("local", std::move(local));
        Json summary = Json().set("total", items.size()).set("ok", items.size() - failed).set("failed", failed);
        if (dry) summary.set("dry_run", true);
        return out.set("summary", std::move(summary));
    }

    Json save(const Json& a, Call&) {
        return Json().set("ok", true).set("path", host.save(text(a, "path", "")));
    }

    Json where(const Json&, Call& c) {
        const Host::State s = host.state();
        if (!s.open) throw Error(s.closed);
        return reading(c, [&](const Open& o) {
            Json r = Json().set("addr", s.cursor ? Json(hex(s.cursor)) : Json()).set("fn", brief(o, s.function ? o.program.function(s.function) : nullptr));
            if (s.cursor) r.set("line", o.listing.textAt(s.cursor));
            return r;
        });
    }

    Json jump(const Json& a, Call& c) {
        VA va = 0;
        const std::string addr = text(a, "addr");
        reading(c, [&](const Open& o) { va = address(o, addr); return Json(); });
        host.show(va);
        return Json().set("ok", true).set("addr", hex(va));
    }
};

Tools::Tools(Host& host) : impl_(std::make_unique<Impl>(host)) {
    list_ = Json::list();
    Impl& t = *impl_;
    const auto add = [&](const char* name, const char* about, const std::string& properties, std::initializer_list<const char*> needed, Json (Impl::*run)(const Json&, Call&), bool changes = false) {
        std::string err;
        auto p = Json::parse("{" + properties + "}", err);
        if (!p) throw std::logic_error(std::string(name) + ": " + err);
        Json required = Json::list();
        for (const char* n : needed) required.add(n);
        list_.add(Json().set("name", name).set("description", about)
            .set("inputSchema", Json().set("type", "object").set("properties", std::move(*p)).set("required", std::move(required)))
            .set("annotations", Json().set("readOnlyHint", !changes).set("destructiveHint", false).set("openWorldHint", false)));
        t.tools.push_back({name, [&t, run](const Json& a, Call& c) { return (t.*run)(a, c); }});
    };
    const std::string addr = R"("addr":{"type":"string","description":"Address like 0x140001000, offset from the image base, or name"})";
    const auto several = [](const char* key, const char* about) { return "\"" + std::string(key) + R"(":{"anyOf":[{"type":"array","items":{"type":"string"}},{"type":"string"}],"description":")" + about + "\"}"; };
    const auto integer = [](const char* key, const char* about) { return ",\"" + std::string(key) + R"(":{"type":"integer","description":")" + about + "\"}"; };
    const auto boolean = [](const char* key, const char* about) { return ",\"" + std::string(key) + R"(":{"type":"boolean","description":")" + about + "\"}"; };
    const auto pages = [&](const char* what) {
        const std::string one = R"({"type":"object","properties":{"filter":{"type":"string","description":"Part of the name, a pattern with * and ?, or /regular expression/"},"offset":{"type":"integer","description":"Start index"},"count":{"type":"integer","description":"Max results, 100 when left out, 0 for all"}}})";
        return R"("queries":{"anyOf":[{"type":"array","items":)" + one + "}," + one + R"(],"description":")" + what + "\"}";
    };

    add("server_health", "State of the server and of the open program: path, image base, whether the analysis is done.", "", {}, &Impl::health);
    add("survey_binary", "Overview of the program in one call: file, segments, entry points, counts, the most used strings and functions, imports by category, call graph summary. Use this first. detail_level 'minimal' leaves the lists out.",
        R"("detail_level":{"type":"string","enum":["standard","minimal"],"description":"'standard' or 'minimal'"})", {}, &Impl::survey);
    add("lookup_funcs", "Find functions by address (also one inside of the function) or name.", several("queries", "Addresses or names"), {"queries"}, &Impl::lookup);
    add("list_funcs", "List functions by address, optionally filtered by name, in pages.", pages("What to list"), {}, &Impl::listFunctions);
    add("decompile", "Pseudocode of the function at an address, with the addresses of the functions and globals in it.", addr, {"addr"}, &Impl::decompile);
    add("disasm", "Disassembly of the function at an address, in pages.", addr + integer("max_instructions", "Max instructions (default 1000, max 50000)") + integer("offset", "Skip the first N instructions") + boolean("include_total", "Also give the number of instructions"), {"addr"}, &Impl::disassemble);
    add("analyze_function", "Everything about one function: pseudocode, strings, constants, callers, callees, references, blocks.", addr + boolean("include_asm", "Also the disassembly"), {"addr"}, &Impl::analyze);
    add("xrefs_to", "What refers to addresses or names: calls, jumps, reads, writes, pointers in data.", several("addrs", "Addresses or names") + integer("limit", "Max references per address (default 100, max 1000)"), {"addrs"}, &Impl::xrefsTo);
    add("callees", "What functions call, imports included.", several("addrs", "Function addresses or names") + integer("limit", "Max callees per function (default 200, max 500)"), {"addrs"}, &Impl::callees);
    add("callgraph", "Call graph from one or more functions down.", several("roots", "Function addresses or names to start from") + integer("max_depth", "Default 5") + integer("max_nodes", "Default 1000") + integer("max_edges", "Default 5000") + integer("max_edges_per_func", "Default 200"), {"roots"}, &Impl::callgraph);
    add("basic_blocks", "Control flow graph of functions: blocks with their successors and predecessors.", several("addrs", "Function addresses or names") + integer("max_blocks", "Max blocks per function (default 1000)") + integer("offset", "Skip the first N blocks"), {"addrs"}, &Impl::blocks);
    const std::string page = R"("filter":{"type":"string","description":"Part of the name, a pattern with * and ?, or /regular expression/"})" + integer("offset", "Start index") + integer("count", "Max results, 100 when left out, 0 for all");
    add("imports", "Imported functions with their module, in pages.", page, {}, &Impl::imports);
    add("exports", "Exported functions, in pages.", page, {}, &Impl::exports);
    add("list_globals", "Global variables that code uses, optionally filtered by name, in pages.", pages("What to list"), {}, &Impl::globals);
    add("find_regex", "Search the strings of the program with a regular expression, ignoring case.", R"("pattern":{"type":"string","description":"Regular expression"})" + integer("limit", "Max matches (default 30, max 500)") + integer("offset", "Skip the first N matches"), {"pattern"}, &Impl::findRegex);
    add("find_bytes", "Search bytes, with ? for unknown ones.", several("patterns", "Bytes like '48 8B ?? ?\?', several patterns as a list") + integer("limit", "Max matches per pattern (default 1000, max 10000)") + integer("offset", "Skip the first N matches"), {"patterns"}, &Impl::findBytes);
    add("find", "Addresses of strings that contain a text, instructions that use a constant, or code and data that refer to an address.",
        R"("type":{"type":"string","enum":["string","immediate","data_ref","code_ref"],"description":"What the targets are"},)" + several("targets", "Texts, numbers, or addresses") + integer("limit", "Max matches per target (default 1000, max 10000)") + integer("offset", "Skip the first N matches"), {"type", "targets"}, &Impl::find);
    add("search_text", "Search the text of the disassembly. Give start and end to make it quick in a large program; cursor.next is the start of the next page.",
        R"("pattern":{"type":"string","description":"Text to search for"},"start":{"type":"string","description":"Address or name to start at"},"end":{"type":"string","description":"Address or name to stop before"})" + integer("limit", "Max hits (default 30, max 500)") + boolean("regex", "The pattern is a regular expression") + boolean("case_sensitive", "Default false") + boolean("code_only", "Only executable segments (default true)"), {"pattern"}, &Impl::searchText);
    add("make_signature", "The shortest byte signature that is only at an address, with operands left open so it survives new builds.",
        several("addrs", "Addresses or names") + R"(,"format":{"type":"string","enum":["ida","x64dbg","mask"],"description":"Default ida"})" + boolean("wildcard_operands", "Leave addresses and 32-bit operands open (default true)") + integer("max_length", "Give up after this many bytes (default 1000)"), {"addrs"}, &Impl::signature);
    const auto regions = [](const char* key, const char* more, const char* about) {
        const std::string one = std::string(R"({"type":"object","properties":{"addr":{"type":"string","description":"Address or name"},)") + more + R"(},"required":["addr"]})";
        return "\"" + std::string(key) + R"(":{"anyOf":[{"type":"array","items":)" + one + "}," + one + R"(],"description":")" + about + "\"}";
    };
    add("get_bytes", "Read bytes of the program.", regions("regions", R"("size":{"type":"integer","description":"Number of bytes, up to 65536"})", "What to read"), {"regions"}, &Impl::getBytes);
    add("get_int", "Read integers of the program.", regions("queries", R"("ty":{"type":"string","description":"i8, u8, i16, u16, i32, u32, i64, u64, with be behind it for big endian"})", "What to read"), {"queries"}, &Impl::getInt);
    add("get_string", "Read strings of the program.", several("addrs", "Addresses or names"), {"addrs"}, &Impl::getString);
    add("get_global_value", "Value a global variable has in the file.", several("queries", "Addresses or names"), {"queries"}, &Impl::globalValue);
    add("int_convert", "Convert numbers to decimal, hex, bytes, ASCII and binary.",
        R"("inputs":{"anyOf":[{"type":"array","items":{"type":"object","properties":{"text":{"type":"string","description":"Number"},"size":{"type":"integer","description":"Bytes, worked out when left out"}},"required":["text"]}},{"type":"object","properties":{"text":{"type":"string"},"size":{"type":"integer"}},"required":["text"]}],"description":"Numbers to convert"})", {"inputs"}, &Impl::convert);
    add("get_cursor", "Where the user is in the window: address and function.", "", {}, &Impl::where);
    add("jump_to", "Show an address to the user in the window.", addr, {"addr"}, &Impl::jump, true);
    add("rename", "Rename functions, global variables and the variables and parameters of functions. An empty name brings the default one back.",
        R"("batch":{"type":"object","properties":{"func":{"type":"array","items":{"type":"object","properties":{"addr":{"type":"string","description":"Function address or name"},"name":{"type":"string","description":"New name"}},"required":["addr","name"]}},"data":{"type":"array","items":{"type":"object","properties":{"old":{"type":"string","description":"Current name or address"},"new":{"type":"string","description":"New name"}},"required":["old","new"]}},"local":{"type":"array","items":{"type":"object","properties":{"func_addr":{"type":"string","description":"Address or name of the function"},"old":{"type":"string","description":"Current name in the pseudocode, like v5 or a1"},"new":{"type":"string","description":"New name"}},"required":["func_addr","old","new"]}},"dry_run":{"type":"boolean","description":"Only check"}},"description":"What to rename"})", {"batch"}, &Impl::rename, true);
    add("set_comments", "Set comments at addresses. They show in the disassembly, the graph and the pseudocode. An empty comment deletes one.",
        R"("items":{"type":"array","items":{"type":"object","properties":{"addr":{"type":"string","description":"Address or name"},"comment":{"type":"string","description":"The comment, one line"}},"required":["addr","comment"]},"description":"What to comment"})", {"items"}, &Impl::setComments, true);
    add("idb_save", "Save the database with the names. Never writes over any other file than the open database.", R"("path":{"type":"string","description":"Where to, when not to the usual place; ends with .veldb"})", {}, &Impl::save, true);
}

Tools::~Tools() = default;

bool Tools::has(const std::string& name) const { return std::any_of(impl_->tools.begin(), impl_->tools.end(), [&](const Tool& t) { return t.name == name; }); }

Json Tools::call(const std::string& name, const Json& arguments, Call& call) {
    for (const Tool& t : impl_->tools) if (t.name == name) return t.run(arguments, call);
    throw Error("There is no tool \"" + name + "\"");
}

}
