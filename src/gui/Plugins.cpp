#include "gui/Plugins.h"
#include "analysis/AsmPrinter.h"
#include "analysis/DataRefs.h"
#include "core/Failure.h"
#include "gui/App.h"
#include "gui/Window.h"
#include "imgui_internal.h"
#include "velocity_sdk.h"
#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <malloc.h>
#include <mutex>
#include <shared_mutex>
#include <tuple>

struct VdPlugin {
    struct Command {
        std::string  title, shortcut, note;
        ImGuiKeyChord keys = 0;
        uint32_t     flags = 0;
        VdCallback   run = nullptr;
        void*        user = nullptr;
    };
    struct Window {
        std::string title;
        float       width = 0, height = 0;
        VdCallback  draw = nullptr;
        void*       user = nullptr;
        bool        open = true, fresh = true;
        std::map<ImGuiID, std::string> codes;
    };
    std::filesystem::path                path;
    std::string                          file, name, version, author, about, problem;
    HMODULE                              module = nullptr;
    void (VD_CALL* unload)() = nullptr;
    void (VD_CALL* event)(int) = nullptr;
    bool                                 on = true, running = false, chosen = false;
    std::vector<Command>                 commands;
    std::vector<std::unique_ptr<Window>> windows;
};

namespace velocity_dism::gui {

namespace fs = std::filesystem;

namespace {
struct Settings {
    bool                               off = false;
    std::map<std::string, std::string> values;
};
struct Call {
    VdPlugin*  plugin = nullptr;
    VdCallback run = nullptr;
    void*      user = nullptr;
    std::string what;
};
}

static std::vector<std::unique_ptr<VdPlugin>> g_plugins;
static std::map<std::string, Settings>        g_settings;
static std::wstring                           g_folder;
static DWORD                                  g_window = 0;
static bool                                   g_drawing = false, g_reload = false;
static int                                    g_disabled = 0;
static VdPlugin::Window*                      g_drawn = nullptr;
static DWORD                                  g_cellCrash = 0;
static std::vector<std::pair<std::string, bool>> g_switches;
static std::vector<std::wstring>              g_chosen;
static std::vector<Call>                      g_commands;
static std::mutex                             g_callsLock;
static std::deque<Call>                       g_calls;
static std::deque<std::pair<std::string, std::string>> g_messages;
static std::mutex                             g_outputLock;
static std::vector<std::string>               g_output;
static size_t                                 g_outputSeen = 0;
static ListState                              g_outputList;
static bool                                   g_outputOpen = false, g_outputShown = false, g_manage = false;
static u64                                    g_opened = 0;
static VA                                     g_base = 0;
static bool                                   g_renamed = false, g_commented = false;
static thread_local std::string               t_error;

static bool onWindow() { return GetCurrentThreadId() == g_window; }

static std::string utf8(const std::wstring& s) {
    std::string out((size_t)std::max(0, WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0, nullptr, nullptr)), 0);
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), (int)out.size(), nullptr, nullptr);
    return out;
}

static void write(const std::string& text) {
    const std::lock_guard lock(g_outputLock);
    for (size_t at = 0; at <= text.size();) {
        const size_t end = std::min(text.find('\n', at), text.size());
        std::string line = text.substr(at, end - at);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        g_output.push_back(std::move(line));
        at = end + 1;
    }
    constexpr size_t kMost = 20000;
    if (g_output.size() > kMost) g_output.erase(g_output.begin(), g_output.begin() + (ptrdiff_t)(g_output.size() - kMost / 2));
}

static int stopped(DWORD code, DWORD& out) { out = code; return EXCEPTION_EXECUTE_HANDLER; }

static bool shielded(void (*run)(void*), void* with, DWORD& code) {
    __try {
        run(with);
        return true;
    } __except (stopped(GetExceptionCode(), code)) {
        if (code == EXCEPTION_STACK_OVERFLOW) _resetstkoflw();
        return false;
    }
}

template <class F>
static bool shield(F&& f, DWORD& code) {
    using Plain = std::remove_reference_t<F>;
    return shielded([](void* p) { (*static_cast<Plain*>(p))(); }, const_cast<void*>(static_cast<const void*>(&f)), code);
}

static void forget(VdPlugin& p) {
    p.running = false;
    p.commands.clear();
    for (auto& w : p.windows) w->open = false;
    std::erase_if(g_commands, [&](const Call& c) { return c.plugin == &p; });
    const std::lock_guard lock(g_callsLock);
    std::erase_if(g_calls, [&](const Call& c) { return c.plugin == &p; });
}

static void crashed(VdPlugin& p, DWORD code, const std::string& where) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%08lX", code);
    p.problem = code == 0xE06D7363 ? "Stopped: it threw an error nobody caught in " + where : "Crashed in " + where + " (" + b + ")";
    forget(p);
    g.status = p.name + " crashed and is turned off";
    write("[" + p.name + "] " + p.problem);
}

template <class F>
static bool enter(VdPlugin& p, const std::string& where, F&& f) {
    DWORD code = 0;
    if (shield(f, code)) return true;
    crashed(p, code, where);
    return false;
}

struct Reading {
    std::shared_lock<std::shared_mutex> hold;
    bool ok = false;
    Reading() {
        if (!onWindow()) hold = holdProgram();
        ok = g.program && g.listing && g.image && g.pool;
    }
    explicit operator bool() const { return ok; }
};

template <class R, class F>
static R answer(R otherwise, F&& f) {
    try {
        const Reading open;
        if (!open) { t_error = "No program is open"; return otherwise; }
        return f();
    } catch (const std::exception& e) {
        t_error = failureText(e);
        return otherwise;
    }
}

static const char* keep(std::string& where, std::string text) { where = std::move(text); return where.c_str(); }

static int VD_CALL apiProgram(VdProgram* out) {
    if (!out) return 0;
    *out = {};
    return answer(0, [&] {
        static thread_local std::string path;
        out->path = keep(path, g.sourcePath);
        out->base = g.image->imageBase();
        out->size = g.image->imageSize();
        out->entry = g.image->entryPoint();
        out->bits = g.image->is64() ? 64 : 32;
        out->format = g.image->format() == Format::MachO ? VD_FORMAT_MACHO : VD_FORMAT_PE;
        out->functions = g.program->functionCount();
        out->sections = g.image->sections().size();
        out->imports = g.image->imports().size();
        out->exports = g.image->exports().size();
        return 1;
    });
}

static int VD_CALL apiSection(uint64_t index, VdSection* out) {
    if (!out) return 0;
    *out = {};
    return answer(0, [&] {
        const auto& all = g.image->sections();
        if (index >= all.size()) return 0;
        const Section& s = all[(size_t)index];
        static thread_local std::string name;
        out->name = keep(name, s.name);
        out->start = g.image->rvaToVA(s.rva);
        out->end = out->start + std::max(s.virtualSize, s.rawSize);
        out->flags = (s.readable ? VD_READABLE : 0) | (s.writable ? VD_WRITABLE : 0) | (s.executable ? VD_EXECUTABLE : 0);
        return 1;
    });
}

static int fill(const analysis::Function* f, VdFunction& out) {
    if (!f) return 0;
    static thread_local std::string name;
    out.name = keep(name, f->name);
    out.start = f->entry;
    out.end = f->end;
    out.blocks = (uint32_t)f->blocks.size();
    out.instructions = (uint32_t)f->insns.size();
    out.flags = (f->thunk ? VD_FUNCTION_THUNK : 0) | (f->noreturn ? VD_FUNCTION_NO_RETURN : 0);
    return 1;
}

static int VD_CALL apiFunction(uint64_t index, VdFunction* out) {
    if (!out) return 0;
    *out = {};
    return answer(0, [&] { return index < g.program->functionCount() ? fill(&g.program->functions().at((size_t)index), *out) : 0; });
}

static int VD_CALL apiFunctionAt(uint64_t address, VdFunction* out) {
    if (!out) return 0;
    *out = {};
    return answer(0, [&] { return fill(g.program->functionContaining(address), *out); });
}

static bool decodeAt(VA va, disasm::Instruction& in, ZydisDecodedInstruction& d, ZydisDecodedOperand* ops) {
    const u8* p = g.image->ptrFromVA(va);
    if (!p) return false;
    const size_t left = g.image->imageSize() - (size_t)g.image->vaToRVA(va);
    return disasm::Disassembler(g.image->bitness()).decode(va, p, std::min<size_t>(left, ZYDIS_MAX_INSTRUCTION_LENGTH), in, d, ops);
}

static int VD_CALL apiInstruction(uint64_t address, VdInstruction* out) {
    if (!out) return 0;
    *out = {};
    return answer(0, [&] {
        disasm::Instruction in;
        ZydisDecodedInstruction d;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!decodeAt(address, in, d, ops)) return 0;
        out->address = address;
        out->length = in.length;
        using Flow = disasm::FlowKind;
        out->flow = in.flow == Flow::Call ? VD_FLOW_CALL : in.flow == Flow::Jump ? VD_FLOW_JUMP : in.flow == Flow::CondJump ? VD_FLOW_BRANCH
                  : in.flow == Flow::Return ? VD_FLOW_RETURN : in.flow == Flow::Interrupt ? VD_FLOW_INTERRUPT : VD_FLOW_NORMAL;
        std::memcpy(out->bytes, in.bytes, std::min(sizeof out->bytes, sizeof in.bytes));
        out->displacement_at = d.raw.disp.size ? d.raw.disp.offset : 0;
        out->displacement_size = (uint8_t)(d.raw.disp.size / 8);
        out->immediate_at = d.raw.imm[0].size ? d.raw.imm[0].offset : 0;
        out->immediate_size = (uint8_t)(d.raw.imm[0].size / 8);
        out->second_immediate_at = d.raw.imm[1].size ? d.raw.imm[1].offset : 0;
        out->second_immediate_size = (uint8_t)(d.raw.imm[1].size / 8);
        std::snprintf(out->mnemonic, sizeof out->mnemonic, "%s", ZydisMnemonicGetString(d.mnemonic));
        if (in.hasTarget) { out->target = in.target; out->target_kind = VD_TARGET_CODE; return 1; }
        analysis::forEachDataRef(*g.image, address, d, ops, [&](VA to, u8 access) {
            if (out->target_kind) return;
            out->target = to;
            out->target_kind = access == analysis::kAccAddr ? VD_TARGET_ADDRESS : VD_TARGET_MEMORY;
        });
        return 1;
    });
}

static int VD_CALL apiImport(uint64_t index, VdImport* out) {
    if (!out) return 0;
    *out = {};
    return answer(0, [&] {
        const auto& all = g.image->imports();
        if (index >= all.size()) return 0;
        const ImportedSymbol& s = all[(size_t)index];
        static thread_local std::string module, name;
        out->module = keep(module, s.dll);
        out->name = keep(name, s.name);
        out->address = s.iatVA;
        out->ordinal = s.ordinal;
        return 1;
    });
}

static int VD_CALL apiExport(uint64_t index, VdExport* out) {
    if (!out) return 0;
    *out = {};
    return answer(0, [&] {
        const auto& all = g.image->exports();
        if (index >= all.size()) return 0;
        const ExportedSymbol& s = all[(size_t)index];
        static thread_local std::string name;
        out->name = keep(name, s.name);
        out->address = s.va;
        out->ordinal = s.ordinal;
        return 1;
    });
}

static size_t VD_CALL apiRead(uint64_t address, void* out, size_t size) {
    if (!out || !size) return 0;
    return answer<size_t>(0, [&]() -> size_t {
        if (!g.image->vaInImage(address)) return 0;
        const size_t at = (size_t)g.image->vaToRVA(address), n = std::min(size, g.image->imageSize() - at);
        std::memcpy(out, g.image->imageData() + at, n);
        return n;
    });
}

static int commonness(u8 b) {
    static const auto table = [] {
        std::array<int, 256> t{};
        int rank = 256;
        for (const int c : {0x00, 0xFF, 0x48, 0x8B, 0x89, 0xCC, 0x0F, 0xE8, 0x24, 0x8D, 0x4C, 0x44, 0x01, 0x83, 0x85, 0xC0, 0x20, 0x10, 0x08, 0x74, 0x75, 0x41, 0x49, 0x4D, 0x45, 0x28, 0x30, 0x18, 0x02, 0x04, 0x03, 0xC3, 0xEB, 0x40, 0x90})
            t[(size_t)c] = rank--;
        return t;
    }();
    return table[b];
}

static size_t VD_CALL apiFind(const uint8_t* bytes, const uint8_t* mask, size_t size, uint64_t from, uint64_t to, uint64_t* out, size_t most) {
    if (!bytes || !size || !most) return 0;
    return answer<size_t>(0, [&]() -> size_t {
        const u64 base = g.image->imageBase(), whole = g.image->imageSize();
        const u64 first = !from && !to ? 0 : from <= base ? 0 : from - base;
        const u64 last = !from && !to ? whole : to <= base ? 0 : std::min<u64>(to - base, whole);
        if (size > whole || first >= last || last - first < size) return 0;
        const std::vector<u8> want(bytes, bytes + size), care = mask ? std::vector<u8>(mask, mask + size) : std::vector<u8>(size, 0xFF);
        size_t anchor = size;
        for (size_t i = 0; i < size; ++i)
            if (care[i] == 0xFF && (anchor == size || commonness(want[i]) < commonness(want[anchor]))) anchor = i;
        const u8* mem = g.image->imageData();
        const auto same = [&](const u8* p) {
            for (size_t i = 0; i < size; ++i) if ((p[i] ^ want[i]) & care[i]) return false;
            return true;
        };
        constexpr size_t kPiece = 1u << 20;
        const size_t starts = (size_t)(last - first - size + 1), pieces = (starts + kPiece - 1) / kPiece, batch = std::max<size_t>(2, (size_t)g.pool->size() * 2);
        size_t found = 0;
        std::vector<std::vector<u32>> hits(batch);
        for (size_t p = 0; p < pieces && found < most; p += batch) {
            const size_t count = std::min(batch, pieces - p);
            g.pool->parallelWork(0, count, 1, [&](size_t k, unsigned) {
                std::vector<u32>& mine = hits[k];
                mine.clear();
                const size_t a = (size_t)first + (p + k) * kPiece, b = (size_t)first + std::min((p + k + 1) * kPiece, starts);
                for (size_t at = a; at < b && mine.size() < most - found; ++at) {
                    if (anchor < size) {
                        const void* hit = std::memchr(mem + at + anchor, want[anchor], b - at);
                        if (!hit) break;
                        at = (size_t)(static_cast<const u8*>(hit) - mem) - anchor;
                    }
                    if (same(mem + at)) mine.push_back((u32)at);
                }
            });
            for (size_t k = 0; k < count; ++k)
                for (const u32 at : hits[k]) {
                    if (found >= most) break;
                    if (out) out[found] = base + at;
                    ++found;
                }
        }
        return found;
    });
}

static size_t VD_CALL apiReferences(uint64_t address, VdReference* out, size_t most) {
    return answer<size_t>(0, [&]() -> size_t {
        const auto all = g.program->xrefsTo(address);
        for (size_t i = 0; out && i < std::min(most, all.size()); ++i) {
            using Kind = analysis::XrefKind;
            const Kind k = all[i].kind;
            out[i] = {all[i].from, (uint32_t)(k == Kind::Call ? VD_REF_CALL : k == Kind::Jump || k == Kind::Branch ? VD_REF_JUMP : k == Kind::Read ? VD_REF_READ : k == Kind::Write ? VD_REF_WRITE : VD_REF_ADDRESS), 0};
        }
        return all.size();
    });
}

static size_t VD_CALL apiStrings(uint64_t* out, size_t most) {
    return answer<size_t>(0, [&]() -> size_t {
        const std::vector<analysis::StringRef> scanned = onWindow() && g.stringsScanned ? std::vector<analysis::StringRef>() : analysis::findStrings(*g.program, *g.pool);
        const auto& all = onWindow() && g.stringsScanned ? g.strings : scanned;
        for (size_t i = 0; out && i < std::min(most, all.size()); ++i) out[i] = g.image->rvaToVA(all[i].rva);
        return all.size();
    });
}

static const char* VD_CALL apiString(uint64_t address) {
    return answer<const char*>(nullptr, [&]() -> const char* {
        const auto s = g.program->stringAt(address);
        if (!s) return nullptr;
        static thread_local std::string text;
        return keep(text, s->text);
    });
}

static const char* VD_CALL apiName(uint64_t address) {
    return answer<const char*>(nullptr, [&]() -> const char* {
        if (!g.image->vaInImage(address)) return nullptr;
        static thread_local std::string text;
        return keep(text, unmarked(g.program->refName(address)));
    });
}

static int VD_CALL apiAddressOf(const char* name, uint64_t* out) {
    if (!name || !out) return 0;
    *out = 0;
    return answer(0, [&] {
        const auto va = g.program->resolveName(name);
        if (va) *out = *va;
        return va ? 1 : 0;
    });
}

static const char* VD_CALL apiDisassembly(uint64_t address) {
    return answer<const char*>(nullptr, [&]() -> const char* {
        if (!g.image->vaInImage(address)) return nullptr;
        static thread_local std::string text;
        disasm::Instruction in;
        ZydisDecodedInstruction d;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (g.program->isCodeByte(address) && decodeAt(address, in, d, ops)) {
            std::string s = unmarked(analysis::AsmPrinter(*g.program).text(in));
            if (const size_t gap = s.find(' '); gap != std::string::npos) s.erase(gap + 1, std::min(s.find_first_not_of(' ', gap), s.size()) - gap - 1);
            while (!s.empty() && s.back() == ' ') s.pop_back();
            return keep(text, std::move(s));
        }
        const std::string row = g.listing->row(g.listing->rowForVA(address));
        const size_t from = std::min(row.find_first_not_of(' ', analysis::Listing::textFrom(row)), row.size());
        return keep(text, row.substr(from));
    });
}

static const char* VD_CALL apiPseudocode(uint64_t address) {
    return answer<const char*>(nullptr, [&]() -> const char* {
        const analysis::Function* f = g.program->functionContaining(address);
        if (!f) { t_error = "There is no function at that address"; return nullptr; }
        static thread_local std::string text;
        return keep(text, decomp::Decompiler(*g.program).decompile(*f, tweaksOf(g.image->vaToRVA(f->entry))));
    });
}

static int notHere(const char* what) {
    t_error = std::string(what) + " works only on the window's thread, use run_on_window";
    return 0;
}

static int VD_CALL apiCursor(uint64_t* out) {
    if (!out) return 0;
    *out = 0;
    if (!onWindow()) return notHere("cursor");
    const auto at = g.program ? cursor() : std::nullopt;
    if (at) *out = *at;
    return at ? 1 : 0;
}

static const char* VD_CALL apiHighlighted() {
    if (!onWindow()) { notHere("highlighted"); return nullptr; }
    static std::string text;
    return g.program && g.listing ? keep(text, unmarked(highlighted())) : nullptr;
}

static int VD_CALL apiJump(uint64_t address) {
    if (!onWindow()) return notHere("jump");
    return answer(0, [&] {
        if (jumpTo(address)) return 1;
        t_error = "That address is not in any section";
        return 0;
    });
}

static int VD_CALL apiRename(uint64_t address, const char* name) {
    if (!onWindow()) return notHere("rename");
    if (!name) return 0;
    return answer(0, [&] {
        std::string why;
        { const Change change; why = g.program->rename(address, name); }
        if (!why.empty()) { t_error = why; return 0; }
        renamed();
        return 1;
    });
}

static const char* VD_CALL apiComment(uint64_t address) {
    return answer<const char*>(nullptr, [&]() -> const char* {
        const std::string* s = g.image->vaInImage(address) ? g.program->comment(address) : nullptr;
        if (!s) return nullptr;
        static thread_local std::string text;
        return keep(text, *s);
    });
}

static int VD_CALL apiSetComment(uint64_t address, const char* text) {
    if (!onWindow()) return notHere("set_comment");
    return answer(0, [&] {
        if (!g.image->vaInImage(address)) { t_error = "That address is not in the program"; return 0; }
        setComment(address, text ? text : "");
        return 1;
    });
}

static const char* VD_CALL apiLastError() { return t_error.c_str(); }

static void VD_CALL apiPrint(VdPlugin* self, const char* text) { if (self && text) write("[" + self->name + "] " + text); }

static void VD_CALL apiStatus(const char* text) {
    if (!text) return;
    if (onWindow()) g.status = text; else notHere("status");
}

static void VD_CALL apiMessage(VdPlugin* self, const char* text) {
    if (!self || !text) return;
    const std::lock_guard lock(g_outputLock);
    if (g_messages.size() < 20) g_messages.push_back({self->name, text});
}

static void VD_CALL apiCopy(const char* text) {
    if (!text) return;
    if (onWindow()) ImGui::SetClipboardText(text); else notHere("copy");
}

static void* VD_CALL apiWindowHandle() { return window::handle(); }

static ImGuiKeyChord chordOf(const std::string& text, std::string& why) {
    ImGuiKeyChord mods = 0;
    ImGuiKey key = ImGuiKey_None;
    for (size_t at = 0; at <= text.size();) {
        const size_t end = std::min(text.find('+', at), text.size());
        std::string part = text.substr(at, end - at);
        part.erase(std::remove(part.begin(), part.end(), ' '), part.end());
        std::string low = part;
        for (char& c : low) c = (char)std::tolower((unsigned char)c);
        at = end + 1;
        if (low == "ctrl") { mods |= ImGuiMod_Ctrl; continue; }
        if (low == "alt") { mods |= ImGuiMod_Alt; continue; }
        if (low == "shift") { mods |= ImGuiMod_Shift; continue; }
        if (key != ImGuiKey_None) { key = ImGuiKey_None; break; }
        for (int k = ImGuiKey_NamedKey_BEGIN; k < ImGuiKey_NamedKey_END && key == ImGuiKey_None; ++k) {
            const char* const known = ImGui::GetKeyName((ImGuiKey)k);
            if (low.size() == std::strlen(known) && !_strnicmp(low.c_str(), known, low.size())) key = (ImGuiKey)k;
        }
        if (key == ImGuiKey_None) break;
    }
    const bool letter = (key >= ImGuiKey_A && key <= ImGuiKey_Z) || (key >= ImGuiKey_0 && key <= ImGuiKey_9), function = key >= ImGuiKey_F1 && key <= ImGuiKey_F12;
    if (!letter && !function) { why = "\"" + text + "\" is not a shortcut, use something like Ctrl+Alt+S"; return 0; }
    if (letter && !(mods & (ImGuiMod_Ctrl | ImGuiMod_Alt))) { why = text + " needs Ctrl or Alt"; return 0; }
    static constexpr ImGuiKeyChord C = ImGuiMod_Ctrl, A = ImGuiMod_Alt, S = ImGuiMod_Shift;
    static constexpr ImGuiKeyChord kOwn[] = {C | ImGuiKey_O, C | ImGuiKey_W, C | ImGuiKey_S, C | S | ImGuiKey_S, C | ImGuiKey_G, C | ImGuiKey_F, C | ImGuiKey_X, C | ImGuiKey_C, C | ImGuiKey_A, C | ImGuiKey_V, C | ImGuiKey_Z, C | ImGuiKey_Y,
        C | ImGuiKey_D, C | ImGuiKey_T, C | ImGuiKey_I, C | ImGuiKey_B, C | ImGuiKey_U, C | S | ImGuiKey_U, A | ImGuiKey_T, A | ImGuiKey_I, A | ImGuiKey_B, A | ImGuiKey_C, A | ImGuiKey_F4, S | ImGuiKey_F4, S | ImGuiKey_F12, ImGuiKey_F5};
    const ImGuiKeyChord all = mods | key;
    bool taken = std::find(std::begin(kOwn), std::end(kOwn), all) != std::end(kOwn) || (mods == (C | A) && key >= ImGuiKey_0 && key <= ImGuiKey_8);
    for (const auto& p : g_plugins) for (const auto& c : p->commands) taken |= c.keys == all;
    if (taken) { why = text + " is used by something else"; return 0; }
    return all;
}

static int VD_CALL apiAddCommand(VdPlugin* self, const VdCommand* c) {
    if (!self || !c || !c->title || !c->title[0] || !c->run) { t_error = "A command needs a title and a function to run"; return 0; }
    if (!onWindow()) return notHere("add_command");
    VdPlugin::Command to;
    to.title = c->title;
    to.flags = c->flags;
    to.run = c->run;
    to.user = c->user;
    if (c->shortcut && c->shortcut[0]) {
        to.keys = chordOf(c->shortcut, to.note);
        if (to.keys) to.shortcut = c->shortcut; else t_error = to.note;
    }
    self->commands.push_back(std::move(to));
    return 1;
}

static int VD_CALL apiOpenWindow(VdPlugin* self, const char* title, float width, float height, VdCallback draw, void* user) {
    if (!self || !title || !title[0] || !draw) { t_error = "A window needs a title and a function that draws it"; return 0; }
    if (!onWindow()) return notHere("open_window");
    for (auto& w : self->windows)
        if (w->title == title) { w->draw = draw; w->user = user; w->open = w->fresh = true; return 1; }
    auto w = std::make_unique<VdPlugin::Window>();
    w->title = title;
    w->width = std::clamp(width, 120.0f, 4000.0f);
    w->height = std::clamp(height, 80.0f, 4000.0f);
    w->draw = draw;
    w->user = user;
    self->windows.push_back(std::move(w));
    return 1;
}

static int VD_CALL apiCloseWindow(VdPlugin* self, const char* title) {
    if (!self || !title) return 0;
    if (!onWindow()) return notHere("close_window");
    for (auto& w : self->windows) if (w->title == title && w->open) { w->open = false; return 1; }
    return 0;
}

static int VD_CALL apiRunOnWindow(VdPlugin* self, VdCallback run, void* user) {
    if (!self || !run) return 0;
    {
        const std::lock_guard lock(g_callsLock);
        g_calls.push_back({self, run, user, "run_on_window"});
    }
    PostMessageW(window::handle(), WM_NULL, 0, 0);
    return 1;
}

static const char* VD_CALL apiSetting(VdPlugin* self, const char* key) {
    if (!self || !key) return nullptr;
    if (!onWindow()) { notHere("setting"); return nullptr; }
    const auto it = g_settings.find(self->file);
    if (it == g_settings.end()) return nullptr;
    const auto v = it->second.values.find(key);
    return v == it->second.values.end() ? nullptr : v->second.c_str();
}

static int VD_CALL apiSetSetting(VdPlugin* self, const char* key, const char* value) {
    if (!self || !key || !key[0]) return 0;
    if (!onWindow()) return notHere("set_setting");
    auto& all = g_settings[self->file].values;
    if (value) all[key] = value; else all.erase(key);
    ImGui::MarkIniSettingsDirty();
    return 1;
}

static bool drawing(const char* what) {
    if (g_drawing && onWindow()) return true;
    t_error = std::string(what) + " works only while a window of the plugin is drawn";
    return false;
}

static void VD_CALL uiText(const char* text) { if (text && drawing("ui_text")) { ImGui::PushTextWrapPos(0); ImGui::TextUnformatted(text); ImGui::PopTextWrapPos(); } }

static void VD_CALL uiNote(const char* text) {
    if (!text || !drawing("ui_note")) return;
    ImGui::PushStyleColor(ImGuiCol_Text, col::kDim);
    uiText(text);
    ImGui::PopStyleColor();
}

static void VD_CALL uiSeparator() { if (drawing("ui_separator")) ImGui::Separator(); }
static void VD_CALL uiSameLine() { if (drawing("ui_same_line")) ImGui::SameLine(); }

static void VD_CALL uiDisabled(int disabled) {
    if (!drawing("ui_disabled")) return;
    if (disabled && !g_disabled) { ImGui::BeginDisabled(); g_disabled = 1; }
    else if (!disabled && g_disabled) { ImGui::EndDisabled(); g_disabled = 0; }
}

static int VD_CALL uiButton(const char* label) { return label && drawing("ui_button") && ImGui::Button(label, ImVec2(0, px(25))); }

static int VD_CALL uiCheckbox(const char* label, int* value) {
    if (!label || !value || !drawing("ui_checkbox")) return 0;
    bool on = *value != 0;
    const bool changed = ImGui::Checkbox(label, &on);
    *value = on;
    return changed;
}

static int VD_CALL uiChoice(const char* label, int* value, const char* const* items, int count) {
    if (!label || !value || !items || count <= 0 || !drawing("ui_choice")) return 0;
    ImGui::SetNextItemWidth(px(200));
    return ImGui::Combo(label, value, items, count);
}

static int VD_CALL uiInput(const char* label, const char* hint, char* text, size_t size) {
    if (!label || !text || !size || !drawing("ui_input")) return VD_INPUT_NONE;
    const std::string was = text;
    ImGui::PushFont(fonts.mono, 13);
    const bool enter = ImGui::InputTextWithHint(label, hint ? hint : "", text, size, ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::PopFont();
    return enter ? VD_INPUT_ENTER : was != text ? VD_INPUT_CHANGED : VD_INPUT_NONE;
}

static void VD_CALL uiCode(const char* id, const char* text, int lines) {
    if (!id || !text || !drawing("ui_code")) return;
    ImGui::PushID(id);
    ImGui::PushFont(fonts.mono, 13);
    const ImGuiID own = ImGui::GetID("##code");
    std::string& copy = g_drawn->codes[own];
    if (copy != text) {
        if (ImGui::GetActiveID() == own) ImGui::ClearActiveID();
        copy = text;
    }
    const float bar = ImGui::GetStyle().ScrollbarSize, high = ImGui::GetTextLineHeight() * (float)std::clamp(lines, 1, 100) + ImGui::GetStyle().FramePadding.y * 2 + (lines > 1 ? bar : 0);
    if (lines <= 1) { ImGui::SetNextItemWidth(-FLT_MIN); ImGui::InputText("##code", copy.data(), copy.size() + 1, ImGuiInputTextFlags_ReadOnly | ImGuiInputTextFlags_AutoSelectAll); }
    else ImGui::InputTextMultiline("##code", copy.data(), copy.size() + 1, ImVec2(-FLT_MIN, high), ImGuiInputTextFlags_ReadOnly);
    ImGui::PopFont();
    ImGui::PopID();
}

static void VD_CALL uiProgress(float done, const char* text) {
    if (!drawing("ui_progress")) return;
    ImGui::ProgressBar(done < 0 ? -1.0f * (float)ImGui::GetTime() : std::min(done, 1.0f), ImVec2(-FLT_MIN, px(20)), text ? text : "");
}

static int64_t VD_CALL uiTable(const char* id, const char* const* columns, int count, uint64_t rows, float height, VdCellText cell, void* user) {
    if (!id || !columns || count < 1 || count > 32 || !cell || !drawing("ui_table")) return -1;
    int64_t clicked = -1;
    const ImGuiTableFlags flags = ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable;
    const float tall = height > 0 ? px(height) : std::max(px(60), ImGui::GetContentRegionAvail().y + px(height));
    if (!ImGui::BeginTable(id, count, flags, ImVec2(0, tall))) return -1;
    ImGui::TableSetupScrollFreeze(0, 1);
    for (int c = 0; c < count; ++c) ImGui::TableSetupColumn(columns[c] ? columns[c] : "", c + 1 < count ? ImGuiTableColumnFlags_WidthFixed : ImGuiTableColumnFlags_WidthStretch);
    ImGui::TableHeadersRow();
    ImGui::PushFont(fonts.mono, 12);
    ImGuiListClipper clip;
    clip.Begin((int)std::min<uint64_t>(rows, 50'000'000));
    while (clip.Step())
        for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
            ImGui::TableNextRow();
            ImGui::PushID(r);
            for (int c = 0; c < count; ++c) {
                ImGui::TableSetColumnIndex(c);
                const char* text = nullptr;
                DWORD code = 0;
                std::string shown;
                if (!g_cellCrash && !shield([&] { if ((text = cell(user, (uint64_t)r, c))) shown = text; }, code)) g_cellCrash = code;
                if (!c) {
                    if (ImGui::Selectable("##row", false, ImGuiSelectableFlags_SpanAllColumns)) clicked = r;
                    ImGui::SameLine(0, 0);
                }
                ImGui::TextUnformatted(shown.c_str());
            }
            ImGui::PopID();
        }
    ImGui::PopFont();
    ImGui::EndTable();
    return clicked;
}

static const VdApi kApi = {
    sizeof(VdApi), VD_SDK_VERSION,
    apiProgram, apiSection, apiFunction, apiFunctionAt, apiInstruction, apiImport, apiExport, apiRead, apiFind, apiReferences, apiStrings, apiString, apiName, apiAddressOf, apiDisassembly, apiPseudocode,
    apiCursor, apiHighlighted, apiJump, apiRename, apiLastError,
    apiPrint, apiStatus, apiMessage, apiCopy, apiWindowHandle, apiAddCommand, apiOpenWindow, apiCloseWindow, apiRunOnWindow, apiSetting, apiSetSetting,
    uiText, uiNote, uiSeparator, uiSameLine, uiDisabled, uiButton, uiCheckbox, uiChoice, uiInput, uiCode, uiProgress, uiTable,
    apiComment, apiSetComment,
};

static std::string systemError(DWORD code) {
    char b[300] = "";
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, b, sizeof b, nullptr);
    while (n && (b[n - 1] == '\n' || b[n - 1] == '\r' || b[n - 1] == '.' || b[n - 1] == ' ')) b[--n] = 0;
    return n ? b : "error " + std::to_string(code);
}

enum class Look { Fine, OtherSize, NoPlugin, Unreadable };

static Look lookAt(const fs::path& path) {
    std::error_code ec;
    const uintmax_t size = fs::file_size(path, ec);
    if (ec || size > (256u << 20)) return Look::Unreadable;
    std::vector<char> file((size_t)size);
    std::ifstream in(path, std::ios::binary);
    if (!in.read(file.data(), (std::streamsize)file.size())) return Look::Unreadable;
    const auto at = [&](u64 where, auto& to) {
        if (where > file.size() || sizeof to > file.size() - (size_t)where) return false;
        std::memcpy(&to, file.data() + where, sizeof to);
        return true;
    };
    IMAGE_DOS_HEADER dos;
    DWORD mark = 0;
    IMAGE_FILE_HEADER head;
    WORD magic = 0;
    if (!at(0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 || !at((u64)dos.e_lfanew, mark) || mark != IMAGE_NT_SIGNATURE) return Look::Unreadable;
    const u64 optional = (u64)dos.e_lfanew + 4 + sizeof head;
    if (!at(optional - sizeof head, head) || !at(optional, magic)) return Look::Unreadable;
    const bool x64 = magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    std::vector<IMAGE_SECTION_HEADER> sections(head.NumberOfSections);
    for (size_t i = 0; i < sections.size(); ++i) if (!at(optional + head.SizeOfOptionalHeader + i * sizeof sections[0], sections[i])) return Look::Unreadable;
    const auto offset = [&](DWORD rva) -> u64 {
        for (const auto& x : sections) if (rva >= x.VirtualAddress && rva - x.VirtualAddress < x.SizeOfRawData) return (u64)x.PointerToRawData + (rva - x.VirtualAddress);
        return ~0ull;
    };
    IMAGE_DATA_DIRECTORY dir;
    IMAGE_EXPORT_DIRECTORY table;
    if (!at(optional + (x64 ? offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) : offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory)), dir) || !dir.VirtualAddress || !at(offset(dir.VirtualAddress), table)) return Look::NoPlugin;
    bool info = false, load = false;
    for (DWORD i = 0; i < std::min<DWORD>(table.NumberOfNames, 65536) && !(info && load); ++i) {
        DWORD name = 0;
        char text[16];
        if (!at(offset(table.AddressOfNames) + i * 4ull, name) || !at(offset(name), text)) continue;
        info |= !std::memcmp(text, "vd_plugin_info", 15);
        load |= !std::memcmp(text, "vd_plugin_load", 15);
    }
    if (!info || !load) return Look::NoPlugin;
    return head.Machine == (sizeof(void*) == 8 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386) ? Look::Fine : Look::OtherSize;
}

static std::string shortened(const char* s, const char* otherwise) {
    std::string t = s && s[0] ? s : otherwise;
    for (char& c : t) if ((unsigned char)c < ' ') c = ' ';
    return t.size() > 200 ? t.substr(0, 200) : t;
}

static void release(VdPlugin& p) {
    if (p.running && p.unload) enter(p, "vd_plugin_unload", [&] { p.unload(); });
    forget(p);
    p.windows.clear();
    if (p.module) FreeLibrary(p.module);
    p.module = nullptr;
    p.unload = nullptr;
    p.event = nullptr;
}

static void begin(VdPlugin& p) {
    release(p);
    p.problem.clear();
    const char* const mine = sizeof(void*) == 8 ? "64-bit" : "32-bit";
    const char* const other = sizeof(void*) == 8 ? "32-bit" : "64-bit";
    switch (lookAt(p.path)) {
        case Look::OtherSize: p.problem = std::string("This is a ") + other + " plugin and Velocity Dism is running as " + mine; return;
        case Look::NoPlugin: p.problem = "This is not a Velocity Dism plugin: it does not export vd_plugin_info and vd_plugin_load"; return;
        case Look::Unreadable: p.problem = "The file could not be read or is no DLL"; return;
        case Look::Fine: break;
    }
    DWORD before = 0, error = 0, code = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &before);
    const bool calm = shield([&] {
        p.module = LoadLibraryExW(p.path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        if (!p.module) error = GetLastError();
    }, code);
    SetThreadErrorMode(before, nullptr);
    if (!p.module || !calm) { p.problem = "Windows did not load it: " + systemError(calm ? error : code); return; }
    const auto info = reinterpret_cast<const VdPluginInfo* (VD_CALL*)()>(GetProcAddress(p.module, "vd_plugin_info"));
    const auto load = reinterpret_cast<int (VD_CALL*)(const VdApi*, VdPlugin*)>(GetProcAddress(p.module, "vd_plugin_load"));
    p.unload = reinterpret_cast<void (VD_CALL*)()>(GetProcAddress(p.module, "vd_plugin_unload"));
    p.event = reinterpret_cast<void (VD_CALL*)(int)>(GetProcAddress(p.module, "vd_plugin_event"));
    const auto drop = [&](const std::string& why) {
        const std::string was = p.problem;
        p.unload = nullptr;
        release(p);
        p.problem = was.empty() ? why : was;
    };
    const VdPluginInfo* about = nullptr;
    uint32_t sdk = 0;
    if (!enter(p, "vd_plugin_info", [&] {
            about = info ? info() : nullptr;
            if (!about) return;
            sdk = about->sdk;
            p.name = shortened(about->name, p.file.c_str());
            p.version = shortened(about->version, "");
            p.author = shortened(about->author, "");
            p.about = shortened(about->description, "");
        })) return drop({});
    if (!about || !sdk) return drop("vd_plugin_info did not return anything");
    if (sdk > VD_SDK_VERSION) return drop("It was made with version " + std::to_string(sdk) + " of the SDK and this Velocity Dism has version " + std::to_string(VD_SDK_VERSION));
    int ok = 0;
    t_error.clear();
    if (!enter(p, "vd_plugin_load", [&] { ok = load ? load(&kApi, &p) : 0; })) return drop({});
    if (!ok) return drop("vd_plugin_load returned 0, so it did not start" + (t_error.empty() ? "" : ". Last error: " + t_error));
    p.running = true;
}

static VdPlugin* known(const fs::path& path) {
    for (auto& p : g_plugins) if (!_wcsicmp(p->path.c_str(), path.c_str())) return p.get();
    return nullptr;
}

static VdPlugin& remember(const fs::path& path) {
    if (VdPlugin* p = known(path)) return *p;
    auto p = std::make_unique<VdPlugin>();
    p->path = path;
    p->file = p->name = utf8(path.filename().wstring());
    const auto it = g_settings.find(p->file);
    p->on = it == g_settings.end() || !it->second.off;
    return *g_plugins.emplace_back(std::move(p));
}

std::wstring pluginFolder() {
    if (g_folder.empty()) {
        std::wstring exe(32768, L'\0');
        exe.resize(GetModuleFileNameW(nullptr, exe.data(), (DWORD)exe.size()));
        g_folder = (fs::path(exe).parent_path() / L"plugins").wstring();
    }
    return g_folder;
}

void setPluginFolder(const std::wstring& path) { g_folder = path; }

static void scan() {
    std::error_code ec;
    std::vector<fs::path> files;
    for (fs::directory_iterator it(pluginFolder(), ec), end; !ec && it != end; it.increment(ec))
        if (!_wcsicmp(it->path().extension().c_str(), L".dll") && it->is_regular_file(ec)) files.push_back(it->path());
    std::sort(files.begin(), files.end());
    for (const fs::path& f : files) {
        if (!known(f) && lookAt(f) == Look::NoPlugin) continue;
        VdPlugin& p = remember(f);
        if (p.on && !p.running) begin(p);
    }
}

static void announce() {
    size_t bad = 0;
    std::string first;
    for (const auto& p : g_plugins) if (p->on && !p->running && !bad++) first = p->file + ": " + p->problem;
    if (bad) g.status = "Plugin not loaded, " + first + (bad > 1 ? " (and " + std::to_string(bad - 1) + " more)" : "");
}

static void reloadNow() {
    for (auto& p : g_plugins) release(*p);
    std::error_code ec;
    std::erase_if(g_plugins, [&](const auto& p) { return !fs::exists(p->path, ec); });
    for (auto& p : g_plugins) if (p->chosen && p->on) begin(*p);
    scan();
    size_t running = 0;
    for (const auto& p : g_plugins) running += p->running;
    g.status = counted(running) + (running == 1 ? " plugin loaded" : " plugins loaded");
    announce();
}

void reloadPlugins() { g_reload = true; }

void switchPlugin(size_t i, bool on) { if (i < g_plugins.size()) g_switches.push_back({g_plugins[i]->file, on}); }

bool loadPlugin(const std::wstring& path) {
    if (path.empty()) return false;
    g_chosen.push_back(path);
    return true;
}

void pluginRenamed() { g_renamed = true; }
void pluginCommented() { g_commented = true; }

static void tell(int event) {
    for (size_t i = 0; i < g_plugins.size(); ++i) {
        VdPlugin& p = *g_plugins[i];
        if (p.running && p.event) enter(p, "vd_plugin_event", [&] { p.event(event); });
    }
}

void servePlugins() {
    static bool first = true;
    if (std::exchange(first, false)) {
        g_window = GetCurrentThreadId();
        scan();
        announce();
    }
    if (std::exchange(g_reload, false)) reloadNow();
    for (const auto& [file, on] : std::exchange(g_switches, {}))
        for (auto& p : g_plugins) {
            if (p->file != file) continue;
            p->on = on;
            g_settings[file].off = !on;
            ImGui::MarkIniSettingsDirty();
            if (on) begin(*p); else { release(*p); p->problem.clear(); }
            g.status = p->name + (!on ? " is off" : p->running ? " is on" : " did not start: " + p->problem);
        }
    for (const std::wstring& path : std::exchange(g_chosen, {})) {
        std::error_code ec;
        VdPlugin& p = remember(fs::absolute(path, ec));
        p.on = p.chosen = true;
        begin(p);
        g.status = p.running ? p.name + " is loaded" : p.file + ": " + p.problem;
    }

    const u64 opened = g.program && g.listing ? programsOpened() : 0;
    const VA base = opened ? g.image->imageBase() : 0;
    if (opened != g_opened) {
        if (std::exchange(g_opened, opened)) tell(VD_EVENT_CLOSED);
        if (opened) tell(VD_EVENT_OPENED);
        g_base = base;
        g_renamed = g_commented = false;
    } else if (opened && std::exchange(g_base, base) != base) tell(VD_EVENT_REBASED);
    if (std::exchange(g_renamed, false) && opened) tell(VD_EVENT_RENAMED);
    if (std::exchange(g_commented, false) && opened) tell(VD_EVENT_COMMENTED);

    std::deque<Call> calls;
    { const std::lock_guard lock(g_callsLock); calls.swap(g_calls); }
    for (const Call& c : std::exchange(g_commands, {})) calls.push_back(c);
    for (const Call& c : calls)
        if (c.plugin->running) enter(*c.plugin, c.what, [&] { c.run(c.user); });
}

void stopPlugins() {
    for (auto& p : g_plugins) release(*p);
    g_plugins.clear();
}

static bool usable(const VdPlugin::Command& c) { return !(c.flags & VD_NEEDS_PROGRAM) || (g.program && g.listing); }

static void choose(VdPlugin& p, const VdPlugin::Command& c) { g_commands.push_back({&p, c.run, c.user, "\"" + c.title + "\""}); }

static void entry(VdPlugin& p, size_t i) {
    const VdPlugin::Command& c = p.commands[i];
    ImGui::PushID((int)i);
    if (ImGui::MenuItem(c.title.c_str(), c.shortcut.empty() ? nullptr : c.shortcut.c_str(), false, usable(c))) choose(p, c);
    ImGui::PopID();
}

void drawPluginMenu() {
    bool any = false;
    for (auto& p : g_plugins) {
        if (!p->running || p->commands.empty()) continue;
        any = true;
        ImGui::PushID(p.get());
        if (p->commands.size() == 1) entry(*p, 0);
        else if (ImGui::BeginMenu(p->name.c_str())) {
            for (size_t i = 0; i < p->commands.size(); ++i) entry(*p, i);
            ImGui::EndMenu();
        }
        ImGui::PopID();
    }
    if (!any) ImGui::MenuItem("No plugins are loaded", nullptr, false, false);
    ImGui::Separator();
    if (ImGui::MenuItem("Manage plugins...")) g_manage = true;
    if (ImGui::MenuItem("Load plugin...")) askLoadPlugin();
    if (ImGui::MenuItem("Reload plugins")) reloadPlugins();
    if (ImGui::MenuItem("Open plugins folder")) openPluginFolder();
    ImGui::Separator();
    if (ImGui::MenuItem("Output", nullptr, g_outputOpen)) g_outputOpen = !g_outputOpen;
}

void drawPluginEntries() {
    bool any = false;
    for (auto& p : g_plugins)
        for (size_t i = 0; p->running && i < p->commands.size(); ++i) {
            if (!(p->commands[i].flags & VD_CODE_MENU)) continue;
            if (!std::exchange(any, true)) ImGui::Separator();
            ImGui::PushID(p.get());
            entry(*p, i);
            ImGui::PopID();
        }
}

void pluginKeys() {
    const ImGuiKeyChord mods = ImGui::GetIO().KeyMods;
    for (auto& p : g_plugins)
        for (const auto& c : p->commands)
            if (p->running && c.keys && (c.keys & ImGuiMod_Mask_) == mods && ImGui::IsKeyPressed((ImGuiKey)(c.keys & ~ImGuiMod_Mask_), false) && usable(c)) choose(*p, c);
}

std::vector<PluginRow> pluginRows() {
    std::vector<PluginRow> out;
    for (const auto& p : g_plugins) {
        PluginRow r{p->file, utf8(p->path.wstring()), p->name, p->version, p->author, p->about, p->problem, {}, p->commands.size(), p->on, p->running};
        for (const auto& c : p->commands) if (!c.note.empty()) r.notes.push_back(c.title + ": " + c.note);
        out.push_back(std::move(r));
    }
    return out;
}

static void drawWindows() {
    for (size_t i = 0; i < g_plugins.size(); ++i) {
        VdPlugin& p = *g_plugins[i];
        std::erase_if(p.windows, [](const auto& w) { return !w->open; });
        for (size_t k = 0; k < p.windows.size(); ++k) {
            VdPlugin::Window& w = *p.windows[k];
            if (!w.open) continue;
            const ImGuiViewport* v = ImGui::GetMainViewport();
            ImGui::SetNextWindowSize(ImVec2(std::min(px(w.width), v->WorkSize.x), std::min(px(w.height), v->WorkSize.y)), ImGuiCond_FirstUseEver);
            ImGui::SetNextWindowPos(ImVec2(v->WorkPos.x + v->WorkSize.x / 2, v->WorkPos.y + v->WorkSize.y / 2), ImGuiCond_FirstUseEver, ImVec2(0.5f, 0.5f));
            if (std::exchange(w.fresh, false)) ImGui::SetNextWindowFocus();
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(px(12), px(10)));
            ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(px(8), px(8)));
            if (ImGui::Begin((w.title + "###" + p.file + "/" + w.title).c_str(), &w.open, ImGuiWindowFlags_NoCollapse)) {
                ImGuiIO& io = ImGui::GetIO();
                const bool asserts = std::exchange(io.ConfigErrorRecoveryEnableAssert, false), tips = std::exchange(io.ConfigErrorRecoveryEnableTooltip, false);
                ImGuiErrorRecoveryState state;
                ImGui::ErrorRecoveryStoreState(&state);
                const int clippers = ImGui::GetCurrentContext()->ClipperTempDataStacked;
                const std::string where = "the window \"" + w.title + "\"";
                g_drawing = true;
                g_drawn = &w;
                g_disabled = 0;
                g_cellCrash = 0;
                bool fine = enter(p, where, [&] { w.draw(w.user); });
                if (fine && g_cellCrash) { crashed(p, g_cellCrash, where); fine = false; }
                if (g_disabled && fine) ImGui::EndDisabled();
                g_disabled = 0;
                g_drawing = false;
                g_drawn = nullptr;
                ImGuiContext& own = *ImGui::GetCurrentContext();
                const auto report = own.ErrorCallback;
                const bool log = io.ConfigErrorRecoveryEnableDebugLog;
                if (!fine) { own.ErrorCallback = nullptr; io.ConfigErrorRecoveryEnableDebugLog = false; }
                ImGui::ErrorRecoveryTryToRecoverState(&state);
                own.ClipperTempDataStacked = clippers;
                own.ErrorCallback = report;
                io.ConfigErrorRecoveryEnableDebugLog = log;
                io.ConfigErrorRecoveryEnableAssert = asserts;
                io.ConfigErrorRecoveryEnableTooltip = tips;
            }
            ImGui::End();
            ImGui::PopStyleVar(2);
        }
    }
}

static void drawOutput() {
    size_t count;
    {
        const std::lock_guard lock(g_outputLock);
        count = g_output.size();
    }
    if (count != g_outputSeen) {
        if (!g_outputShown) g_outputOpen = g_outputShown = true;
        g_outputList.top = (ImS64)count;
        g_outputSeen = count;
    }
    if (!g_outputOpen) return;
    if (const ImGuiWindow* results = ImGui::FindWindowByName("Results"); results && results->DockId) ImGui::SetNextWindowDockID(results->DockId, ImGuiCond_FirstUseEver);
    else if (const ImGuiWindowSettings* saved = ImGui::FindWindowSettingsByID(ImHashStr("Results")); saved && saved->DockId) ImGui::SetNextWindowDockID(saved->DockId, ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(ImVec2(px(760), px(260)), ImGuiCond_FirstUseEver);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
    if (ImGui::Begin("Output", nullptr, ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoNavInputs)) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 p = ImGui::GetCursorScreenPos();
        const float  w = ImGui::GetContentRegionAvail().x, h = std::floor(px(29)), mid = std::floor(p.y + h / 2), bh = std::floor(px(21));
        dl->AddRectFilled(ImVec2(p.x, p.y + h - 1), ImVec2(p.x + w, p.y + h), col::kBorder);
        textAt(dl, fonts.ui, 13, ImVec2(p.x + px(9), mid - px(7)), col::kText2, "Output");
        const auto link = [&](const char* text, float right) {
            const float tw = textWidth(fonts.ui, 12.5f, text);
            ImGui::SetCursorScreenPos(ImVec2(p.x + w - right - tw, mid - bh / 2));
            const bool hit = ImGui::InvisibleButton(text, ImVec2(std::max(tw, 1.0f), bh));
            textAt(dl, fonts.ui, 12.5f, ImVec2(p.x + w - right - tw, mid - px(6.5f)), ImGui::IsItemHovered() ? col::kText : col::kLilac, text);
            return hit;
        };
        const bool copy = link("Copy all", px(74)), clear = link("Clear", px(34));
        ImGui::SetCursorScreenPos(ImVec2(p.x + w - px(25), mid - bh / 2));
        if (iconButton("close", Icon::Close, ImVec2(px(20), bh), true, "Close the output")) g_outputOpen = false;
        ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h));
        const std::lock_guard lock(g_outputLock);
        if (copy) {
            std::string all;
            for (const std::string& s : g_output) all += s + "\r\n";
            ImGui::SetClipboardText(all.c_str());
        }
        if (clear) { g_output.clear(); g_outputSeen = 0; g_outputList = {}; }
        const float row = std::floor(px(19));
        const ImVec2 room = ImGui::GetContentRegionAvail();
        if (room.y >= row) {
            list("lines", g_outputList, (ImS64)g_output.size(), row, room, [&](ImS64 i, ImVec2 a, ImVec2 b, bool over) {
                if (over) dl->AddRectFilled(a, b, col::kHeader);
                textAt(dl, fonts.mono, 12, ImVec2(a.x + px(9), std::floor(a.y + (row - px(12)) / 2)), col::kText2, g_output[(size_t)i]);
            });
            if (ImGui::BeginPopupContextItem("##menu")) {
                if (ImGui::MenuItem("Copy", nullptr, false, g_outputList.menu >= 0 && g_outputList.menu < (ImS64)g_output.size())) ImGui::SetClipboardText(g_output[(size_t)g_outputList.menu].c_str());
                ImGui::EndPopup();
            }
        }
        if (ImGui::GetCurrentWindow()->DC.IsSetPos) ImGui::Dummy(ImVec2(0, 0));
    }
    ImGui::End();
    ImGui::PopStyleVar(2);
}

void drawPlugins() {
    drawWindows();
    drawOutput();
}

bool takePluginManager() { return std::exchange(g_manage, false); }

bool pluginMessage(std::string& from, std::string& text) {
    const std::lock_guard lock(g_outputLock);
    if (g_messages.empty()) return false;
    std::tie(from, text) = std::move(g_messages.front());
    g_messages.pop_front();
    return true;
}

static std::string packed(const std::string& s) {
    std::string out;
    for (const char c : s) out += c == '\\' ? "\\\\" : c == '\n' ? "\\n" : c == '\r' ? "\\r" : c == '|' ? "\\p" : std::string(1, c);
    return out;
}

static std::vector<std::string> unpacked(const char* s) {
    std::vector<std::string> out(1);
    for (; *s; ++s) {
        if (*s == '|') { out.emplace_back(); continue; }
        if (*s != '\\' || !s[1]) { out.back() += *s; continue; }
        ++s;
        out.back() += *s == 'n' ? '\n' : *s == 'r' ? '\r' : *s == 'p' ? '|' : *s;
    }
    return out;
}

void readPluginSetting(const char* line) {
    if (!std::strncmp(line, "Off=", 4)) { if (const auto f = unpacked(line + 4); !f[0].empty()) g_settings[f[0]].off = true; }
    if (!std::strncmp(line, "Set=", 4)) if (const auto f = unpacked(line + 4); f.size() == 3) g_settings[f[0]].values[f[1]] = f[2];
}

void writePluginSettings(ImGuiTextBuffer& out, const char* type) {
    if (g_settings.empty()) return;
    out.appendf("[%s][Plugins]\n", type);
    for (const auto& [file, s] : g_settings) {
        if (s.off) out.appendf("Off=%s\n", packed(file).c_str());
        for (const auto& [key, value] : s.values) out.appendf("Set=%s|%s|%s\n", packed(file).c_str(), packed(key).c_str(), packed(value).c_str());
    }
    out.append("\n");
}

}
