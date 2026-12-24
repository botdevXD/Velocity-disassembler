#include "gui/App.h"
#include "gui/Debug.h"
#include "gui/Window.h"
#include "gui/Plugins.h"
#include "core/Failure.h"
#include "debug/DebugInfo.h"
#include "imgui_internal.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>

#pragma comment(lib, "comdlg32.lib")

namespace velocity_dism::gui {

App g;

static constexpr const char* kNotPacked = "the program could not be compressed";

static bool looksLikeSystemPath(std::string p) {
    std::transform(p.begin(), p.end(), p.begin(),
                   [](unsigned char c) { return (char)std::tolower(c); });
    std::replace(p.begin(), p.end(), '/', '\\');
    return p.find("\\windows\\system32") != std::string::npos ||
           p.find("\\windows\\syswow64") != std::string::npos ||
           p.find("\\windows\\winsxs")   != std::string::npos;
}

static void waitForPacking() { if (g.bgThread.joinable()) g.bgThread.join(); }

static void clearAll() {
    stopSearch();
    stopDecompiling();
    waitForPacking();
    const Change change;
    debugClosed();
    g.results.reset();
    lit = {};
    g.sortedFns.clear();
    g.listing.reset();
    g.places.clear();
    g.place = 0;
    g.pseudocode.clear();
    g.imagePath.clear();
    g.sourcePath.clear();
    g.dbPath.clear();
    g.packed = {};
    g.packedDebug = {};
    g.dirty = false;
    g.graph.setFunction(nullptr, nullptr);
    g.graphFor = g.graphReveal = 0;
    g.graphSpot.reset();
    g.details = {};
    g.signature.clear();
    g.xrefs.clear();
    g.xrefsOf = ~VA(0);
    g.xrefVA = 0;
    g.symbolsDirty = true;
    g.strings.clear();
    g.stringsShown.clear();
    g.stringsScanned = false;
    g.typeNames = {};
    g.typeNamesShown.clear();
    g.typeNamesReady = false;
    g.edits.clear();
    g.asmNumbers.clear();
    g.selectedFunc = -1;
    g.selectedFuncVA = 0;
    g.program.reset();
    g.image.reset();
    g.pool.reset();
}

struct Job {
    std::string          path;
    bool                 again = false;
    analysis::Database   db;
    analysis::PackedFile packed, packedDebug;
    std::string          pdb;
    int                  threads = analysisSettings.threads;
};

static void analyzeInto(Job& job, AnalysisResult* r, bool& handed) {
    std::string err;
    const auto finish = [&] { r->error = err; g.pendingResult = r; handed = true; g.analysisDone.store(true); };
    r->pool = std::make_unique<ThreadPool>((unsigned)job.threads);
    FileBytes raw;
    if (job.again || analysis::isDatabase(job.path)) {
        r->restore = true;
        if (job.again) { r->db = std::move(job.db); r->packed = std::move(job.packed); r->packedDebug = std::move(job.packedDebug); }
        else if (!analysis::loadDatabase(job.path, r->db, r->packed, r->packedDebug, err)) return finish();
        if (!analysis::unpackFile(r->packed, raw, *r->pool, err)) return finish();
        if (looksLikeSystemPath(r->db.source)) { err = "the database was made from a system file"; return finish(); }
    } else {
        r->db.source = job.path;
        raw = readFile(job.path, err, r->pool.get());
        if (raw.empty()) return finish();
    }
    r->image = Image::fromBytes(raw, r->db.source, err, r->pool.get());
    if (!r->image) return finish();
    if (r->restore) raw = {};
    r->program = std::make_unique<analysis::Program>(r->image.get());
    std::shared_ptr<DebugInfo> pdb;
    if (!job.pdb.empty()) {
        std::string why;
        analysis::PackedFile p;
        pdb = pdb::read(job.pdb, *r->image, *r->pool, why);
        if (pdb && !analysis::packFile(pdb->save(), p, *r->pool, why)) pdb = nullptr;
        if (!pdb) r->note = "PDB not loaded: " + why;
        else {
            r->note = std::to_string(pdb->functions().size()) + " functions and " + std::to_string(pdb->typeCount()) + " types from the PDB";
            r->packedDebug = std::move(p);
            r->newDebug = job.again;
        }
    }
    if (pdb) r->program->setDebug(pdb);
    else if (r->packedDebug.size) {
        FileBytes bytes;
        if (!analysis::unpackFile(r->packedDebug, bytes, *r->pool, err)) return finish();
        const auto debug = DebugInfo::load(bytes, err);
        if (!debug) return finish();
        r->program->setDebug(debug);
    }
    r->stats = analysis::Analyzer(*r->program, *r->pool).run();
    if (r->restore) {
        r->program->rebase(r->db.base, r->pool.get());
        r->program->setNames(r->db.names);
        r->program->setComments(r->db.comments);
        r->program->setMadeStrings(r->db.strings);
    }
    r->listing = std::make_unique<analysis::Listing>(*r->program, r->pool.get());
    const auto& imps = r->image->imports();
    const auto& exps = r->image->exports();
    r->importNames.resize(imps.size());
    r->exportNames.resize(exps.size());
    r->pool->parallelFor(0, imps.size(), [&](size_t i) {
        const auto& s = imps[i];
        r->importNames[i] = s.dll.substr(0, s.dll.find_last_of('.')) + "!" + (s.byOrdinal ? "#" + std::to_string(s.ordinal) : analysis::Program::shown(s.name));
    });
    r->pool->parallelFor(0, exps.size(), [&](size_t i) { r->exportNames[i] = exps[i].name.empty() ? "#" + std::to_string(exps[i].ordinal) : analysis::Program::shown(exps[i].name); });
    const bool pack = !r->restore;
    ThreadPool& pool = *r->pool;
    finish();
    if (pack) analysis::packFile(raw, g.packed, pool, err);
}

static void analyze(Job job) {
    auto* r = new AnalysisResult;
    bool handed = false;
    try {
        analyzeInto(job, r, handed);
    } catch (const std::exception& e) {
        if (handed) { g.packed = {}; return; }
        r->listing.reset();
        r->program.reset();
        r->image.reset();
        r->pool.reset();
        r->error = failureText(e);
        g.pendingResult = r;
        g.analysisDone.store(true);
    }
}

static void start(Job job) {
    g.status = "Loading and analyzing...";
    g.analyzing.store(true);
    waitForPacking();
    try {
        g.bgThread = std::thread(analyze, std::move(job));
    } catch (const std::exception& e) {
        g.analyzing.store(false);
        g.status = "Load failed: " + failureText(e);
    }
}

static void rebuildViews(std::unique_ptr<analysis::Listing> listing);
static void applyEdits(const analysis::Database& db);
static analysis::Database collectEdits();

void finishAnalysis() {
    if (!g.analysisDone.exchange(false)) return;
    std::unique_ptr<AnalysisResult> r(g.pendingResult);
    g.pendingResult = nullptr;
    g.analyzing.store(false);
    if (!r->error.empty()) {
        g.status = "Load failed: " + r->error;
        g.imagePath.clear();
        return;
    }
    const Change change;
    programOpened();
    g.image   = std::move(r->image);
    g.program = std::move(r->program);
    g.pool    = std::move(r->pool);
    if (r->restore) g.packed = std::move(r->packed);
    g.packedDebug = std::move(r->packedDebug);
    g.sourcePath = r->db.source;
    g.importNames = std::move(r->importNames);
    g.exportNames = std::move(r->exportNames);
    if (g.dbPath.empty() && analysis::isDatabase(g.imagePath)) g.dbPath = g.imagePath;
    g.dirty |= r->newDebug;

    rebuildViews(std::move(r->listing));
    debugOpened();
    if (r->restore) applyEdits(r->db);
    if (g.selectedFunc < 0 && !(r->restore && r->db.cursor)) {
        if (g.image->entryPoint() && g.program->functionContaining(g.image->entryPoint())) jumpTo(g.image->entryPoint(), false);
        else if (!g.sortedFns.empty()) jumpTo(g.sortedFns[0]->entry, false);
    }

    char buf[160];
    std::snprintf(buf, sizeof(buf), "%zu functions, %zu blocks, %zu instructions in %.2f s on %u threads",
                  r->stats.functions, r->stats.basicBlocks, r->stats.instructions, r->stats.seconds, r->stats.threads);
    g.status = r->note.empty() ? buf : r->note + ". " + buf;
}

std::string databaseFor(const std::string& program) { return program + "." + kDatabaseExt; }

void openFile(const std::string& path, bool lookForDatabase) {
    if (g.analyzing.load()) return;
    if (looksLikeSystemPath(path)) { g.status = "Refusing to analyze system files."; return; }
    if (lookForDatabase && !analysis::isDatabase(path) && analysis::isDatabase(databaseFor(path))) {
        g.nextPath = path;
        g.askDatabase = true;
        return;
    }
    if (!analysis::isDatabase(path)) {
        if (const std::string pdb = pdb::findFor(path); !pdb.empty()) {
            g.nextPath = path;
            g.pdbPath = pdb;
            g.askPdb = App::Pdb::Found;
            return;
        }
    }
    openWith(path);
}

void openWith(const std::string& path, const std::string& pdb) {
    if (g.analyzing.load()) return;
    const std::string program = path, debug = pdb;
    clearAll();
    g.imagePath = program;
    Job job;
    job.path = program;
    job.pdb  = debug;
    start(std::move(job));
}

void askLoadPdb() {
    if (g.analyzing.load() || !g.program || !g.listing) return;
    char path[MAX_PATH] = {0};
    const std::string folder = std::filesystem::path(g.sourcePath).parent_path().string();
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = window::handle();
    ofn.lpstrFilter = "Program databases (*.pdb)\0*.pdb\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile   = path;
    ofn.nMaxFile    = MAX_PATH;
    ofn.lpstrInitialDir = folder.c_str();
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrTitle  = "Load PDB File";
    if (GetOpenFileNameA(&ofn)) loadPdb(path);
}

void loadPdb(const std::string& path) {
    if (g.analyzing.load() || !g.program || !g.listing) return;
    const auto id = pdb::idOf(g.sourcePath);
    if (id && pdb::matches(path, *id)) { reanalyze(path); return; }
    g.pdbPath = path;
    g.askPdb = id ? App::Pdb::Other : App::Pdb::Unknown;
}

void reanalyze(const std::string& pdb) {
    if (g.analyzing.load() || !g.program || !g.listing) return;
    waitForPacking();
    if (!g.packed.size) { g.status = "Can't analyze again: " + std::string(kNotPacked); return; }
    Job job;
    job.again  = true;
    job.pdb    = pdb;
    job.db     = collectEdits();
    job.packed = std::move(g.packed);
    job.packedDebug = std::move(g.packedDebug);
    const std::string image = g.imagePath, source = g.sourcePath, db = g.dbPath;
    const bool dirty = g.dirty;
    const LitWords words = lit;
    clearAll();
    g.imagePath = image;
    g.sourcePath = source;
    g.dbPath = db;
    g.dirty = dirty;
    lit = words;
    start(std::move(job));
}

void proceed(App::Next what, const std::string& path) {
    using Next = App::Next;
    if (what == Next::Open) openFile(path);
    if (what == Next::Close) { clearAll(); g.status.clear(); }
    if (what == Next::Exit) PostQuitMessage(0);
}

void leave(App::Next what, const std::string& path) {
    if (g.analyzing.load() && what != App::Next::Exit) return;
    if (!g.program || !g.dirty) { proceed(what, path); return; }
    g.next = what;
    g.nextPath = path;
    g.askSave = true;
}

void askOpen() {
    char path[MAX_PATH] = {0};
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = window::handle();
    ofn.lpstrFilter = "Programs and databases (*.exe;*.dll;*.sys;*.dylib;*.veldb)\0*.exe;*.dll;*.sys;*.dylib;*.veldb\0All Files, Mac programs too (*.*)\0*.*\0";
    ofn.lpstrFile   = path;
    ofn.nMaxFile    = MAX_PATH;
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrTitle  = "Open";
    if (GetOpenFileNameA(&ofn))
        leave(App::Next::Open, path);
}

std::string askProgram() {
    char path[MAX_PATH] = {0};
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = window::handle();
    ofn.lpstrFilter = "Programs (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile   = path;
    ofn.nMaxFile    = MAX_PATH;
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrTitle  = "Program to debug";
    return GetOpenFileNameA(&ofn) ? path : "";
}

std::string pathText(const std::wstring& path) {
    const bool utf8 = GetACP() == CP_UTF8;
    bool exact = false;
    const auto narrow = [&](const std::wstring& w) {
        std::string s(w.size() * 4 + 1, '\0');
        BOOL lost = FALSE;
        const int n = WideCharToMultiByte(CP_ACP, utf8 ? 0 : WC_NO_BEST_FIT_CHARS, w.c_str(), (int)w.size(), s.data(), (int)s.size(), nullptr, utf8 ? nullptr : &lost);
        s.resize(n > 0 ? n : 0);
        exact = n > 0 && !lost;
        return s;
    };
    const std::string text = narrow(path);
    if (exact) return text;
    std::wstring brief(32768, L'\0');
    const DWORD n = GetShortPathNameW(path.c_str(), brief.data(), (DWORD)brief.size());
    if (!n || n >= brief.size()) return text;
    brief.resize(n);
    const std::string other = narrow(brief);
    return exact ? other : text;
}

void dropFile(const std::string& path) {
    std::error_code ec;
    std::string kind = std::filesystem::path(path).extension().string();
    std::transform(kind.begin(), kind.end(), kind.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    if (g.analyzing.load()) g.status = "Still analyzing. Drop the file again when it is done.";
    else if (ImGui::GetTopMostPopupModal()) g.status = "Close the dialog first, then drop the file again.";
    else if (std::filesystem::is_directory(path, ec)) g.status = "That is a folder. Drop a program or a database.";
    else if (kind != ".pdb") leave(App::Next::Open, path);
    else if (g.program) loadPdb(path);
    else g.status = "Open the program first, then drop its PDB.";
}

static std::string pseudoLine(i64 r) { return g.pseudocode.substr(g.pseudoRows[r], g.pseudoRows[r + 1] - 1 - g.pseudoRows[r]); }

static void placeNumbers(App::Edits& e) {
    const i64 rows = (i64)g.pseudoRows.size() - 1;
    for (const auto& n : e.saved) {
        auto tryRow = [&](i64 r, bool sameIndex) {
            if (r < 0 || r >= rows) return false;
            const auto lits = literals(pseudoLine(r), false);
            for (size_t i = 0; i < lits.size(); ++i)
                if (lits[i].value == n.value && lits[i].hex != n.hex && (!sameIndex || i == n.index)) {
                    e.numbers[r][(int)i] = {n.hex, n.value};
                    return true;
                }
            return false;
        };
        const i64 at = (i64)std::min<u64>(n.at, (u64)rows);
        bool done = tryRow(at, true);
        for (i64 d = 0; d <= rows && !done; ++d) done = tryRow(at - d, false) || tryRow(at + d, false);
    }
    e.saved.clear();
    for (auto& [r, line] : e.numbers) {
        if (r >= rows) continue;
        const auto lits = literals(pseudoLine(r), false);
        for (auto& [i, b] : line) if (i < (int)lits.size()) b.value = lits[i].value;
    }
}

decomp::Tweaks tweaksOf(RVA fn) {
    const auto it = g.edits.find(fn);
    return it == g.edits.end() ? decomp::Tweaks{} : it->second.tweaks;
}

static const char* const kNoMemory = "// There is not enough memory to decompile this function\n";

struct Decompiling {
    std::thread                   thread;
    std::atomic<bool>             stop{false}, done{false};
    VA                            fn = 0;
    bool                          again = false;
    std::string                   text;
    decomp::Details               details;
    std::optional<CodeView::Spot> spot;
    VA                            goal = 0;
    ~Decompiling() { stop = true; if (thread.joinable()) thread.join(); }
};
static std::unique_ptr<Decompiling>              g_decompiling;
static std::vector<std::unique_ptr<Decompiling>> g_retired;

void interruptDecompiling() {
    if (g_decompiling) g_decompiling->stop = true;
    for (auto& d : g_retired) d->stop = true;
}

void stopDecompiling() {
    interruptDecompiling();
    g_decompiling.reset();
    g_retired.clear();
}

static void startDecompiling(VA fn, bool again, std::optional<CodeView::Spot> spot = {}) {
    if (g_decompiling) { g_decompiling->stop = true; g_retired.push_back(std::move(g_decompiling)); }
    g_decompiling = std::make_unique<Decompiling>();
    Decompiling& d = *g_decompiling;
    d.fn = fn;
    d.again = again;
    d.spot = std::move(spot);
    const auto work = [&d, program = g.program.get(), tweaks = tweaksOf(g.image->vaToRVA(fn))] {
        readProgram(d.stop, [&] {
            try {
                if (const analysis::Function* f = program->function(d.fn)) d.text = decomp::Decompiler(*program, &d.stop).decompile(*f, tweaks, &d.details, true);
            } catch (const std::bad_alloc&) {
                d.text = kNoMemory;
            }
        });
        d.done = true;
    };
    try {
        d.thread = std::thread(work);
    } catch (const std::exception&) {
        d.text = kNoMemory;
        d.done = true;
    }
}

static void showPseudocode(std::string text, VA fn);

static struct { i64 dis = -1, pseudo = -1; VA fn = 0; u64 clicks = 0; } g_synced;

static void synced() { g_synced = {g.disasmView.caretRow(), g.pseudoView.caretRow(), g.selectedFuncVA, g.pseudoView.clicks()}; }

static i64 linearRowOf(VA va, bool exact = false) {
    const analysis::Function* fn = g.program->functionContaining(va);
    const i64 item = fn && (exact || fn->entry != va) ? g.listing->itemRow(va) : -1;
    return item >= 0 ? item : g.listing->rowForVA(va);
}

std::vector<u32> pseudocodeRowsOf(VA va) {
    const analysis::Function* fn = !g.program || g.pseudocode.empty() ? nullptr : g.program->function(g.selectedFuncVA);
    return fn ? decomp::rowsOf(*g.program, *fn, g.details, va) : std::vector<u32>();
}

i64 pseudocodeRowOf(VA va, bool exact) {
    if (va == g.selectedFuncVA && !exact) return -1;
    const auto rows = pseudocodeRowsOf(va);
    return rows.empty() ? -1 : (i64)rows[0];
}

i64 rowOfStop(VA va) {
    static struct { VA fn = 0; u32 row = 0; } last;
    const auto rows = pseudocodeRowsOf(va);
    if (rows.empty()) return -1;
    if (last.fn != g.selectedFuncVA || std::find(rows.begin(), rows.end(), last.row) == rows.end()) last = {g.selectedFuncVA, rows[0]};
    return last.row;
}

std::optional<VA> lineStart(i64 row) {
    const auto& d = g.details;
    if (row < 0 || !g.program || g.pseudocode.empty()) return std::nullopt;
    if (row < (i64)d.body || d.starts.empty()) return g.selectedFuncVA;
    return row < (i64)d.starts.size() && d.starts[row] ? std::optional<VA>(d.starts[row]) : std::nullopt;
}

VA addressOfPseudo(i64 row) {
    row = std::min<i64>(row, std::max<i64>(0, (i64)g.details.starts.size() - 1));
    for (i64 r = row; r >= 0; --r) if (const auto va = lineStart(r)) return *va;
    return 0;
}

static void showInPseudocode(VA va, bool exact = false) {
    if (g_decompiling && g_decompiling->fn == g.selectedFuncVA && !g_decompiling->again) { g_decompiling->goal = va; return; }
    if (va == g.selectedFuncVA && !exact) { g.pseudoView.moveTo(0); return; }
    const auto rows = pseudocodeRowsOf(va);
    if (rows.empty()) return;
    const i64 now = g.pseudoView.caretRow();
    g.pseudoView.moveTo(std::find(rows.begin(), rows.end(), (u32)now) != rows.end() ? now : (i64)rows[0]);
}

void syncViews() {
    if (!g.program || !g.listing || g.pseudocode.empty() || (g_decompiling && !g_decompiling->again)) return;
    const int mode = g.panes[g.pane];
    const bool same = g_synced.fn == g.selectedFuncVA;
    const i64 row = g.pseudoView.caretRow();
    if (mode == kDecompiler && same && (row != g_synced.pseudo || g.pseudoView.clicks() != g_synced.clicks)) {
        const auto now = cursor();
        const auto rows = row == g_synced.pseudo && now ? pseudocodeRowsOf(*now) : std::vector<u32>();
        const VA va = addressOfPseudo(row);
        if (va && std::find(rows.begin(), rows.end(), (u32)row) == rows.end()) g.disasmView.moveTo(linearRowOf(va));
    } else if (mode != kDecompiler && same && g.disasmView.caretRow() != g_synced.dis) {
        if (const auto va = cursor(); va && !pseudocodeRowsOf(*va).empty()) showInPseudocode(*va, mode == kGraph || g.listing->itemRow(*va) == g.disasmView.caretRow());
    }
    synced();
}

void finishDecompiling() {
    g_retired.erase(std::remove_if(g_retired.begin(), g_retired.end(), [](const auto& d) { return d->done.load(); }), g_retired.end());
    if (!g_decompiling || !g_decompiling->done) return;
    const std::unique_ptr<Decompiling> d = std::move(g_decompiling);
    if (!g.program || d->fn != g.selectedFuncVA || g.pseudocode.empty()) return;
    if (d->text.empty()) { startDecompiling(d->fn, d->again, std::move(d->spot)); return; }
    g.details = std::move(d->details);
    showPseudocode(std::move(d->text), d->fn);
    if (d->again) g.pseudoView.refresh((i64)g.pseudoRows.size() - 1);
    else g.pseudoView.setContent(pseudocodeRows(), pseudocodeRow);
    if (d->spot) g.pseudoView.restore(*d->spot);
    else if (d->goal) showInPseudocode(d->goal);
    synced();
}

static void decompileShown(const analysis::Function& fn, bool again = false) {
    if (fn.insns.size() <= decomp::Decompiler::kLarge) {
        if (g_decompiling) { g_decompiling->stop = true; g_retired.push_back(std::move(g_decompiling)); }
        std::string text;
        try {
            text = decomp::Decompiler(*g.program).decompile(fn, tweaksOf(g.image->vaToRVA(fn.entry)), &g.details, true);
        } catch (const std::bad_alloc&) {
            g.details = {};
            text = kNoMemory;
        }
        showPseudocode(std::move(text), fn.entry);
        return;
    }
    again = again && !g.pseudocode.empty() && !(g_decompiling && !g_decompiling->again);
    startDecompiling(fn.entry, again);
    if (again) return;
    g.details = {};
    showPseudocode("// Decompiling " + std::to_string(fn.insns.size()) + " instructions...\n", fn.entry);
}

static void collectNotes() {
    g.notes.clear();
    const analysis::Function* fn = g.program && !g.pseudocode.empty() ? g.program->function(g.selectedFuncVA) : nullptr;
    if (fn) g.notes = decomp::notesOf(*g.program, *fn, g.details, tweaksOf(g.image->vaToRVA(fn->entry)));
}

static std::string noteOnRow(i64 r) {
    std::string out;
    auto it = std::lower_bound(g.notes.begin(), g.notes.end(), r, [](const decomp::Note& n, i64 v) { return (i64)n.row < v; });
    for (; it != g.notes.end() && (i64)it->row == r; ++it) out += (out.empty() ? " " + std::string(1, kNoteMark) + "// " : "; ") + it->text;
    return out;
}

static void showPseudocode(std::string text, VA fn) {
    auto it = g.edits.find(g.image->vaToRVA(fn));
    g.pseudocode = std::move(text);
    g.pseudoRows.assign(1, 0);
    for (size_t i = 0; i < g.pseudocode.size(); ++i)
        if (g.pseudocode[i] == '\n') g.pseudoRows.push_back(i + 1);
    g.signature.clear();
    for (i64 r = 0; r + 1 < (i64)g.pseudoRows.size() && g.signature.empty(); ++r)
        if (std::string line = pseudoLine(r); line.compare(0, 2, "//") != 0) g.signature = unmarked(line);
    if (it != g.edits.end() && !(g_decompiling && !g_decompiling->again)) placeNumbers(it->second);
    collectNotes();
}

i64 pseudocodeRows() { return g.pseudocode.empty() ? 0 : (i64)g.pseudoRows.size() - 1; }

std::string pseudocodeRow(i64 r) {
    std::string line = pseudoLine(r);
    auto it = g.edits.find(g.image->vaToRVA(g.selectedFuncVA));
    if (it != g.edits.end()) line = withBases(std::move(line), r, it->second.numbers, false);
    return g.notes.empty() ? line : line + noteOnRow(r);
}

std::string listingRow(i64 r) { return withBases(g.listing->markedRow(r), r, g.asmNumbers, true); }

static void showFunction(const analysis::Function* fn) {
    auto it = std::lower_bound(g.sortedFns.begin(), g.sortedFns.end(), fn->entry,
                               [](const analysis::Function* f, VA v) { return f->entry < v; });
    if (it == g.sortedFns.end() || *it != fn) return;
    g.selectedFunc = (int)(it - g.sortedFns.begin());
    g.scrollFuncList = true;
    g.xrefVA = fn->entry;
    if (g.selectedFuncVA == fn->entry && !g.pseudocode.empty()) return;
    g.selectedFuncVA = fn->entry;
    decompileShown(*fn);
    g.pseudoView.setContent(pseudocodeRows(), pseudocodeRow);
}

const analysis::Function* shownFunction() {
    return g.selectedFunc >= 0 && g.selectedFunc < (int)g.sortedFns.size() ? g.sortedFns[g.selectedFunc] : nullptr;
}

std::optional<VA> cursor() { return g.listing ? g.listing->addressOf(g.disasmView.caretRow()) : std::nullopt; }

static bool showing(int mode) { return std::find(g.panes.begin(), g.panes.end(), mode) != g.panes.end(); }

static App::Place currentPlace() {
    App::Place p;
    if (!g.pseudocode.empty()) p.fn = g.image->vaToRVA(g.selectedFuncVA);
    p.dis = g.disasmView.spot();
    p.pseudo = g.pseudoView.spot();
    p.graph = g.graph.spot();
    p.mode = g.panes[g.pane];
    if (auto va = g.listing->addressOf(p.dis.row)) p.at = g.image->vaToRVA(*va);
    return p;
}

static void showPlace(const App::Place& p) {
    const analysis::Function* fn = p.fn == p.kNoFunction ? nullptr : g.program->function(g.image->rvaToVA(p.fn));
    if (fn) {
        showFunction(fn);
        g.pseudoView.restore(p.pseudo);
        if (g_decompiling && g_decompiling->fn == fn->entry && !g_decompiling->again) g_decompiling->spot = p.pseudo;
    }
    g.disasmView.restore(p.dis);
    synced();
    g.graphReveal = 0;
    g.graphSpot = p.graph;
    if (!showing(p.mode)) g.panes[g.pane] = p.mode;
}

bool canStep(int by) { return g.listing && (by < 0 ? g.place >= (size_t)-by : g.place + by < g.places.size()); }

void step(int by) {
    if (!canStep(by)) return;
    g.places[g.place] = currentPlace();
    g.place += by;
    showPlace(g.places[g.place]);
}

std::string placeName(int by) { return g.program->where(g.image->rvaToVA(g.places[g.place + by].at)); }

template <class F>
static void visit(bool remember, F&& move) {
    const auto from = currentPlace();
    move();
    const auto to = currentPlace();
    if (!remember || to == from) return;
    if (!g.places.empty()) { g.places.resize(g.place + 1); g.places.back() = from; }
    else if (from.dis.top || from.dis.row) g.places.push_back(from);
    g.places.push_back(to);
    if (g.places.size() > 500) g.places.erase(g.places.begin());
    g.place = g.places.size() - 1;
}

static void follow(VA va, bool exact = false, bool owner = false) {
    if (const analysis::Function* fn = g.program->functionContaining(va)) { showFunction(owner ? g.program->ownerOf(*fn) : fn); g.graphReveal = va; showInPseudocode(va, exact); return; }
    g.xrefVA = va;
    if (!showing(kLinear)) g.panes[g.pane] = kLinear;
}

void jumpToRow(i64 row, int from, int to) {
    const auto va = g.listing ? g.listing->addressOf(row) : std::nullopt;
    if (!va) return;
    visit(true, [&] {
        g.disasmView.select(row, from, to);
        follow(*va);
        if (!showing(kLinear) && !showing(kGraph)) g.panes[g.pane] = g.lastAsm;
    });
    synced();
}

void jumpToLine(RVA rva, i64 line, int from, int to) {
    const analysis::Function* fn = g.program ? g.program->function(g.image->rvaToVA(rva)) : nullptr;
    if (!fn) return;
    visit(true, [&] {
        if (fn->entry != g.selectedFuncVA) follow(fn->entry);
        g.pseudoView.select(line, from, to);
        if (g_decompiling && g_decompiling->fn == fn->entry && !g_decompiling->again) g_decompiling->spot = CodeView::Spot{std::max<i64>(0, line - 3), line, from};
        g.disasmView.scrollTo(linearRowOf(addressOfPseudo(line)));
        if (!showing(kDecompiler)) g.panes[g.pane] = kDecompiler;
    });
    synced();
}

bool jumpTo(VA va, bool remember, bool exact, bool owner) {
    if (!g.program || !g.listing) return false;
    i64 row = linearRowOf(va, exact);
    if (row < 0) {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "0x%llX is not in any section", (unsigned long long)va);
        g.status = buf;
        return false;
    }
    visit(remember, [&] { g.disasmView.scrollTo(row); follow(va, exact, owner); });
    synced();
    return true;
}

bool jumpToCode(VA va, bool remember) { return jumpTo(va, remember, true, g.panes[g.pane] == kDecompiler); }

void showStop(VA va) {
    if (!g.program || !g.listing) return;
    const analysis::Function* fn = g.program->functionContaining(va);
    if (pseudocodeRowsOf(va).empty() || (g.panes[g.pane] != kDecompiler && fn && fn->entry != g.selectedFuncVA)) jumpToCode(va, false);
    if (const i64 row = linearRowOf(va, true); row >= 0) g.disasmView.moveTo(row);
    if (const i64 row = rowOfStop(va); row >= 0) g.pseudoView.moveTo(row);
    g.graphReveal = va;
    synced();
}

std::optional<VA> addressHere() {
    if (!g.program || !g.listing) return std::nullopt;
    if (g.panes[g.pane] != kDecompiler || g.pseudocode.empty()) return cursor();
    return lineStart(g.pseudoView.caretRow());
}

const analysis::Function* functionHere() {
    if (g.program && g.listing && g.panes[g.pane] == kLinear) if (const auto at = cursor()) return g.program->functionContaining(*at);
    return shownFunction();
}

void xrefsHere() {
    if (const analysis::Function* fn = functionHere()) showXrefs(fn->entry);
    else if (const auto at = g.panes[g.pane] == kLinear ? cursor() : std::nullopt) showXrefs(*at);
}

std::vector<std::pair<VA, VA>> lineOf(VA va) {
    std::vector<std::pair<VA, VA>> out;
    const i64 row = rowOfStop(va);
    const analysis::Function* fn = row < 0 ? nullptr : g.program->functionContaining(va);
    if (!fn || fn->insns.size() > 20000) return out;
    for (const auto& i : fn->insns)
        if (const auto rows = pseudocodeRowsOf(i.address); std::find(rows.begin(), rows.end(), (u32)row) != rows.end()) out.push_back({i.address, i.address + i.length});
    return out;
}

void jumpFromXrefs(VA va) {
    const VA of = g.xrefVA;
    jumpTo(va, true, true);
    g.xrefVA = of;
}

void setMode(size_t pane, int mode) {
    const int old = g.panes[pane];
    if (old == mode) return;
    if (mode != kDecompiler) g.lastAsm = mode;
    for (int& m : g.panes) if (m == mode) m = old;
    g.panes[pane] = mode;
    g.pane = pane;
    g.focusPane = (int)pane;
    const auto at = cursor();
    if (!at) return;
    const analysis::Function* fn = g.program->functionContaining(*at);
    if (old == kLinear && fn) {
        if (pseudocodeRowsOf(*at).empty() || (mode == kGraph && fn->entry != g.selectedFuncVA)) { showFunction(fn); showInPseudocode(*at, true); synced(); }
        g.graphReveal = *at;
    } else if (mode == kDecompiler && !fn && !g.pseudocode.empty()) {
        g.disasmView.scrollTo(linearRowOf(addressOfPseudo(g.pseudoView.caretRow())));
        synced();
    } else if (mode == kLinear && g.selectedFunc >= 0 && (!fn || fn->entry != g.selectedFuncVA))
        g.disasmView.scrollTo(g.listing->rowForVA(g.selectedFuncVA));
}

void showMode(int mode) {
    for (size_t i = 0; i < g.panes.size(); ++i)
        if (g.panes[i] == mode) { g.pane = i; g.focusPane = (int)i; if (mode != kDecompiler) g.lastAsm = mode; return; }
    setMode(g.pane, mode);
}

void addPane() {
    for (int mode : {kDecompiler, kLinear, kGraph})
        if (!showing(mode)) { g.panes.push_back(mode); g.splitPane = true; return; }
}

std::optional<VA> wordToVA(const std::string& word) {
    if (!g.program) return std::nullopt;
    if (auto va = g.program->resolveName(word)) return va;
    char* end = nullptr;
    VA va = std::strtoull(word.c_str(), &end, 16);
    if (word.size() > 4 && *end == 0 && g.image->vaInImage(va)) return va;
    return std::nullopt;
}

std::optional<VA> parseTarget(const std::string& text) {
    if (!g.image || text.empty()) return std::nullopt;
    if (auto va = wordToVA(text)) return va;
    char* end = nullptr;
    const u64 v = std::strtoull(text.c_str(), &end, 16);
    if (*end) return std::nullopt;
    if (g.image->vaInImage(v)) return v;
    if (v < g.image->imageSize()) return g.image->rvaToVA(v);
    return std::nullopt;
}

void askRename(VA va, const std::string& name) {
    g.renameVA = va;
    g.renameFrom = name;
    g.renameVariable.clear();
    g.openRename = true;
}

void askRename(const decomp::Variable& v) {
    askRename(g.selectedFuncVA, v.shown);
    g.renameVariable = v.key;
}

const decomp::Variable* variableNamed(const std::string& word) {
    if (g.pseudocode.empty() || word.empty() || isMarked(word)) return nullptr;
    for (const auto& v : g.details.vars) if (v.shown == word) return &v;
    return nullptr;
}

void renameFromView(const std::string& word, int mode) {
    if (!g.program) return;
    if (!word.empty()) {
        if (const auto* v = mode == kDecompiler ? variableNamed(word) : nullptr) askRename(*v);
        else if (auto va = g.program->resolveName(word)) askRename(*va, g.program->symbolName(*va));
        else g.status = word + (mode == kDecompiler ? " is not a variable, a function or a global" : " is not a function or a global");
        return;
    }
    const analysis::Function* fn = shownFunction();
    if (mode == kLinear) {
        const auto va = cursor();
        if (!va) return;
        fn = g.program->functionContaining(*va);
        if (!fn) { askRename(*va, g.program->symbolName(*va)); return; }
    }
    if (fn) askRename(fn->entry, g.program->symbolName(fn->entry));
}

void renamed() {
    g.dirty = true;
    g.symbolsDirty = g.typeNamesDirty = true;
    pluginRenamed();
    if (const analysis::Function* fn = g.pseudocode.empty() ? nullptr : g.program->function(g.selectedFuncVA)) {
        decompileShown(*fn, true);
        g.pseudoView.refresh((i64)g.pseudoRows.size() - 1);
    }
    if (g.graphFor) g.graph.refresh();
}

static void askComment(VA va, VA fn, const std::string& key, const std::string& text, const std::string& where) {
    g.comment = {va, fn, key, text, where};
    g.openComment = true;
}

void commentAddress(VA va) {
    if (!g.program || !g.listing || !g.image->vaInImage(va)) { g.status = "There is no address on this line"; return; }
    const std::string* now = g.program->comment(va);
    askComment(va, 0, {}, now ? *now : std::string(), g.program->where(va));
}

void commentPseudocode(i64 row) {
    const analysis::Function* fn = g.program && !g.pseudocode.empty() ? g.program->function(g.selectedFuncVA) : nullptr;
    decomp::Note at;
    if (!fn || row < 0 || !decomp::notePlace(*g.program, *fn, g.details, (u32)row, at)) { g.status = "This line cannot have a comment"; return; }
    const decomp::Note* now = nullptr;
    for (const decomp::Note& n : g.notes) if (n.row == at.row && (!now || (n.va == at.va && n.key == at.key))) now = &n;
    if (now) at = *now;
    std::string line = unmarked(pseudoLine(row));
    line.erase(0, std::min(line.find_first_not_of(' '), line.size()));
    if (at.key.empty()) askComment(at.va, 0, {}, at.text, line);
    else askComment(0, fn->entry, at.key, at.text, line);
}

void commentsChanged() {
    g.dirty = true;
    collectNotes();
    if (g.graphFor) g.graph.refresh();
    pluginCommented();
}

void setComment(VA va, const std::string& text) {
    { const Change change; g.program->setComment(g.image->vaToRVA(va), text); }
    commentsChanged();
}

void setNote(VA fn, const std::string& key, const std::string& text) {
    {
        const Change change;
        auto& notes = g.edits[g.image->vaToRVA(fn)].tweaks.notes;
        if (std::string s = analysis::cleanComment(text); s.empty()) notes.erase(key); else notes[key] = std::move(s);
    }
    commentsChanged();
}

void toggleString(VA va) {
    if (!g.program || !g.listing) return;
    if (!g.image->vaInImage(va) || g.program->isCodeByte(va)) { g.status = "There is no data here"; return; }
    const auto* made = g.program->madeStringAt(va);
    RVA from = made ? made->first : g.image->vaToRVA(va), to = made ? from + made->second.bytes : from + 1;
    std::string said;
    std::optional<analysis::Listing::Moved> moved;
    {
        const Change change;
        if (made) { g.program->dropString(va); said = "No string any more"; }
        else {
            const std::string why = g.program->makeString(va);
            if (!why.empty()) { g.status = why; return; }
            const auto* now = g.program->madeStringAt(va);
            to = from + now->second.bytes;
            said = g.program->quotedAt(va);
        }
        moved = g.listing->remake(from, to);
        if (moved) {
            NumberBases kept;
            for (auto& [r, line] : g.asmNumbers) if (r < moved->row || r >= moved->row + moved->before) kept[moved->at(r)] = std::move(line);
            g.asmNumbers = std::move(kept);
            for (App::Place& p : g.places) { p.dis.top = moved->at(p.dis.top); p.dis.row = moved->at(p.dis.row); }
            if (g.results && !g.results->pseudo) for (auto& h : g.results->hits) h.row = moved->at(h.row);
        }
    }
    CodeView::Spot spot = g.disasmView.spot();
    const bool here = moved && spot.row >= moved->row && spot.row < moved->row + moved->before;
    if (moved) { spot.top = moved->at(spot.top); spot.row = moved->at(spot.row); }
    g.disasmView.refresh(g.listing->rowCount());
    g.disasmView.restore(spot);
    if (here) g.disasmView.moveTo(g.listing->itemRow(g.image->rvaToVA(from)));
    g.stringsScanned = false;
    renamed();
    synced();
    g.status = said;
}

static void variablesChanged(VA fn) {
    g.dirty = true;
    const analysis::Function* shown = g.pseudocode.empty() || fn != g.selectedFuncVA ? nullptr : g.program->function(fn);
    if (!shown) return;
    decompileShown(*shown, true);
    g.pseudoView.refresh((i64)g.pseudoRows.size() - 1);
}

void switchType(const std::string& variable) {
    const auto* v = variableNamed(variable);
    if (!v) return;
    const Change change;
    auto& plain = g.edits[g.image->vaToRVA(g.selectedFuncVA)].tweaks.plain;
    if (!(plain.erase(v->key) + plain.erase(v->own))) plain.insert(v->key);
    variablesChanged(g.selectedFuncVA);
}

void setVariable(VA fn, const std::string& key, const std::string& name) {
    const Change change;
    auto& names = g.edits[g.image->vaToRVA(fn)].tweaks.names;
    if (name.empty()) names.erase(key); else names[key] = name;
    variablesChanged(fn);
}

std::string renameVariable(VA entry, const std::string& key, const std::string& name) {
    const analysis::Function* fn = g.program->function(entry);
    if (!fn) return "The function is gone";
    decomp::Details other;
    const bool here = entry == g.selectedFuncVA && !g.pseudocode.empty();
    if (!here) decomp::Decompiler(*g.program).decompile(*fn, tweaksOf(g.image->vaToRVA(entry)), &other);
    const auto& all = here ? g.details.vars : other.vars;
    const auto v = std::find_if(all.begin(), all.end(), [&](const auto& x) { return x.key == key; });
    if (v == all.end()) return "The variable is gone";
    if (std::string why = decomp::variableProblem(*g.program, all, key, name); !why.empty()) return why;
    const std::string was = v->shown, own = v->own;
    setVariable(entry, key, name == own ? "" : name);
    g.status = was + " is now " + (name.empty() ? own : name);
    return {};
}

void showXrefs(VA va) {
    g.xrefVA = va;
    g.inspectorTab = 0;
}

static void flipNumber(NumberBases& all, i64 row, int index, const std::string& line, bool asmLine) {
    g.dirty = true;
    auto& of = all[row];
    if (auto it = of.find(index); it != of.end()) { of.erase(it); if (of.empty()) all.erase(row); return; }
    const auto lits = literals(line, asmLine);
    if (index < (int)lits.size()) of[index] = {!lits[index].hex, lits[index].value};
}

void handleCodeEvent(const CodeView::Event& ev, bool pseudo) {
    using Action = CodeView::Action;
    if (!ev.message.empty()) g.status = ev.message;
    if (ev.action == Action::None) return;
    if (ev.action == Action::Comment) {
        if (pseudo) commentPseudocode(ev.row);
        else commentAddress(g.listing->addressOf(ev.row).value_or(~VA(0)));
        return;
    }
    if (ev.action == Action::Point) {
        const auto va = pseudo ? lineStart(ev.row) : g.listing->addressOf(ev.row);
        if (va) toggleBreakpoint(*va); else g.status = "This line has no code of its own";
        return;
    }
    if (ev.action == Action::String) {
        const auto va = pseudo ? wordToVA(ev.word) : g.listing->addressOf(ev.row);
        if (va) toggleString(*va); else g.status = "Click a name of data first";
        return;
    }
    if (ev.action == Action::Rename) { renameFromView(ev.word, pseudo ? kDecompiler : kLinear); return; }
    if (ev.action == Action::Number) {
        const Change change;
        if (pseudo) { flipNumber(g.edits[g.image->vaToRVA(g.selectedFuncVA)].numbers, ev.row, ev.index, pseudoLine(ev.row), false); return; }
        flipNumber(g.asmNumbers, ev.row, ev.index, g.listing->markedRow(ev.row), true);
        if (g.graphFor) g.graph.refresh();
        return;
    }
    auto va = pseudo && variableNamed(ev.word) ? std::nullopt : wordToVA(ev.word);
    if (!va) return;
    if (ev.action == Action::Jump) jumpTo(*va);
    else showXrefs(*va);
}

void handleGraphEvent(const GraphView::Event& ev) {
    using Action = GraphView::Action;
    if (!ev.message.empty()) g.status = ev.message;
    switch (ev.action) {
        case Action::None: return;
        case Action::Select: g.disasmView.scrollTo(g.listing->rowForVA(ev.va)); return;
        case Action::Rename: renameFromView(ev.word, kGraph); return;
        case Action::Comment: commentAddress(ev.va); return;
        case Action::String:
            if (const auto va = wordToVA(ev.word)) toggleString(*va); else g.status = "Click a name of data first";
            return;
        case Action::Number:
            if (const i64 r = g.listing->itemRow(ev.va); r >= 0) { flipNumber(g.asmNumbers, r, ev.index, g.listing->markedRow(r), true); g.graph.refresh(); }
            return;
        case Action::Xrefs:
            if (ev.word.empty()) showXrefs(g.selectedFuncVA);
            else if (auto va = wordToVA(ev.word)) showXrefs(*va);
            return;
        case Action::Jump:
            if (auto va = wordToVA(ev.word)) jumpTo(*va);
            return;
    }
}

NameKind nameKind() {
    return [](const std::string& w) {
        const auto va = !g.program ? std::nullopt : isMarked(w) ? std::optional<VA>(g.image->rvaToVA(markedAt(w))) : g.program->named(w);
        return !va ? Name::None : g.program->isCodeByte(*va) ? Name::Function : Name::Data;
    };
}

static void rebuildViews(std::unique_ptr<analysis::Listing> listing) {
    g.sortedFns.clear();
    for (auto& [va, fn] : g.program->functions()) g.sortedFns.push_back(&fn);
    g.listing = std::move(listing);
    g.xrefs.clear();
    g.xrefsOf = ~VA(0);
    g.disasmView.setContent(g.listing->rowCount(), listingRow);
    g.pseudocode.clear();
    g.selectedFunc = -1;
    g.selectedFuncVA = 0;
    g.symbolsDirty = true;
    g.graph.setFunction(nullptr, nullptr);
    g.graphFor = 0;
    const NameKind kind = nameKind();
    g.disasmView.setNameKind(kind);
    g.pseudoView.setNameKind(kind);
    g.pseudoView.setLineNumbers(true);
    g.graph.setNameKind(kind);
    g.disasmView.setMarks(listingMark);
    g.pseudoView.setMarks(pseudocodeMark);
    g.graph.setMarks(debugMark);
    g.graph.setRewrite([](VA va, std::string text) {
        static const std::string kPlace = ".:0 ";
        if (g.asmNumbers.empty()) return text;
        const i64 r = g.listing->itemRow(va);
        return g.asmNumbers.count(r) ? withBases(kPlace + text, r, g.asmNumbers, true).substr(kPlace.size()) : text;
    });
}

void rebase(VA base) {
    const auto keep = currentPlace();
    const RVA xref = g.image->vaToRVA(g.xrefVA);
    const Change change;
    g.listing.reset();
    g.program->rebase(base, g.pool.get());
    rebuildViews(std::make_unique<analysis::Listing>(*g.program, g.pool.get()));
    showPlace(keep);
    g.dirty = true;
    g.xrefVA = g.image->rvaToVA(xref);
    char s[64];
    std::snprintf(s, sizeof(s), "Rebased to 0x%llX", (unsigned long long)base);
    g.status = s;
}

static analysis::Database collectEdits() {
    analysis::Database db;
    db.source = g.sourcePath;
    db.base   = g.image->imageBase();
    db.names  = g.program->names();
    db.comments = g.program->comments();
    db.strings = g.program->madeStrings();
    db.cursor = currentPlace().at;
    for (const auto& [rva, e] : g.edits) {
        analysis::Database::FunctionEdits f;
        f.plain.assign(e.tweaks.plain.begin(), e.tweaks.plain.end());
        f.numbers = e.saved;
        for (const auto& [r, line] : e.numbers)
            for (const auto& [i, b] : line) f.numbers.push_back({(u64)r, (u32)i, b.hex, b.value});
        f.variables = e.tweaks.names;
        f.notes = e.tweaks.notes;
        if (!f.plain.empty() || !f.numbers.empty() || !f.variables.empty() || !f.notes.empty()) db.functions[rva] = std::move(f);
    }
    for (const auto& [r, line] : g.asmNumbers)
        if (auto va = g.listing->addressOf(r))
            for (const auto& [i, b] : line) db.numbers.push_back({g.image->vaToRVA(*va), (u32)i, b.hex, b.value});
    db.points = savedBreakpoints();
    return db;
}

static void applyEdits(const analysis::Database& db) {
    for (const auto& [rva, f] : db.functions) {
        auto& e = g.edits[rva];
        e.tweaks.plain.insert(f.plain.begin(), f.plain.end());
        e.tweaks.names = f.variables;
        e.tweaks.notes = f.notes;
        e.saved = f.numbers;
    }
    for (const auto& n : db.numbers) {
        const VA va = g.image->rvaToVA(n.at);
        const i64 first = g.listing->rowForVA(va);
        for (i64 r = first; r >= 0 && r < first + 8 && g.listing->addressOf(r) == va; ++r) {
            const auto lits = literals(g.listing->markedRow(r), true);
            if (n.index >= lits.size() || lits[n.index].value != n.value) continue;
            g.asmNumbers[r][(int)n.index] = {n.hex, n.value};
            break;
        }
    }
    loadBreakpoints(db.points);
    if (db.cursor) jumpTo(g.image->rvaToVA(db.cursor));
}

bool saveDatabase(bool as) {
    if (!g.program || !g.listing) return false;
    std::string path = g.dbPath;
    std::error_code ec;
    if (path.empty()) {
        path = databaseFor(g.sourcePath);
        as |= std::filesystem::exists(path, ec);
    }
    if (as) {
        char buf[MAX_PATH] = {0};
        std::snprintf(buf, sizeof(buf), "%s", path.c_str());
        OPENFILENAMEA ofn = {};
        ofn.lStructSize = sizeof(ofn); ofn.hwndOwner = window::handle();
        ofn.lpstrFilter = "Velocity database (*.veldb)\0*.veldb\0";
        ofn.lpstrFile = buf; ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR; ofn.lpstrDefExt = kDatabaseExt;
        ofn.lpstrTitle = "Save Database";
        if (!GetSaveFileNameA(&ofn)) return false;
        path = buf;
    }
    std::string err;
    if (!saveDatabaseTo(path, err)) { g.status = "Save failed: " + err; return false; }
    return true;
}

bool saveDatabaseTo(const std::string& path, std::string& err) {
    waitForPacking();
    if (!g.packed.size) { err = kNotPacked; return false; }
    if (!analysis::saveDatabase(path, collectEdits(), g.packed, g.packedDebug, err)) return false;
    g.dbPath = path;
    g.dirty  = false;
    g.status = "Saved " + path;
    return true;
}

void askLoadPlugin() {
    wchar_t buf[MAX_PATH * 4] = L"";
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof ofn;
    ofn.hwndOwner = window::handle();
    ofn.lpstrFilter = L"Plugins (*.dll)\0*.dll\0";
    ofn.lpstrFile = buf;
    ofn.nMaxFile = (DWORD)std::size(buf);
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrTitle = L"Load plugin";
    if (GetOpenFileNameW(&ofn)) loadPlugin(buf);
}

void openPluginFolder() {
    std::error_code ec;
    std::filesystem::create_directories(pluginFolder(), ec);
    if (ec) { g.status = "The plugins folder could not be made: " + ec.message(); return; }
    ShellExecuteW(window::handle(), L"open", pluginFolder().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void exportC() {
    if (!g.program || !g.pool) return;
    char path[MAX_PATH] = {0};
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn); ofn.hwndOwner = window::handle();
    ofn.lpstrFilter = "C Files (*.c)\0*.c\0All (*.*)\0*.*\0";
    ofn.lpstrFile = path; ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR; ofn.lpstrDefExt = "c";
    ofn.lpstrTitle = "Export Pseudocode";
    if (!GetSaveFileNameA(&ofn)) return;
    g.status = "Exporting pseudocode...";
    std::vector<const analysis::Function*> fns;
    for (auto& [va, fn] : g.program->functions()) fns.push_back(&fn);
    std::ofstream f(path, std::ios::binary);
    f << "// Decompiled by " << kAppName << "\n// image: " << g.program->image()->path()
      << "  arch: " << bitnessName(g.program->image()->bitness())
      << "\n// functions: " << fns.size() << "\n\n"
      << "typedef unsigned char  _BYTE;\ntypedef unsigned short _WORD;\n"
         "typedef unsigned int   _DWORD;\ntypedef unsigned long long _QWORD;\n\n";
    constexpr size_t kBatch = 256;
    std::vector<std::string> outs(kBatch);
    for (size_t base = 0; base < fns.size(); base += kBatch) {
        size_t count = std::min(kBatch, fns.size() - base);
        g.pool->parallelFor(0, count, [&](size_t j) {
            decomp::Decompiler dec(*g.program);
            outs[j] = dec.decompile(*fns[base + j], tweaksOf(g.image->vaToRVA(fns[base + j]->entry)));
        });
        for (size_t j = 0; j < count; ++j) {
            f << "// 0x" << std::hex << fns[base + j]->entry << std::dec << "\n";
            f << outs[j] << "\n";
            outs[j].clear(); outs[j].shrink_to_fit();
        }
    }
    char s[256]; std::snprintf(s, sizeof(s), "Exported %zu functions to %s", fns.size(), path);
    g.status = s;
}

void exportAsm() {
    if (!g.program || !g.image) return;
    char path[MAX_PATH] = {0};
    OPENFILENAMEA ofn = {};
    ofn.lStructSize = sizeof(ofn); ofn.hwndOwner = window::handle();
    ofn.lpstrFilter = "ASM Files (*.asm)\0*.asm\0Text (*.txt)\0*.txt\0All (*.*)\0*.*\0";
    ofn.lpstrFile = path; ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR; ofn.lpstrDefExt = "asm";
    ofn.lpstrTitle = "Export Disassembly";
    if (!GetSaveFileNameA(&ofn)) return;
    g.status = "Exporting disassembly...";
    std::ofstream f(path, std::ios::binary);
    f << "; Disassembly by " << kAppName << "\n; image: " << g.image->path() << "\n\n";
    g.listing->write(f, *g.pool);
    char s[256]; std::snprintf(s, sizeof(s), "Exported disassembly to %s", path);
    g.status = s;
}

}
