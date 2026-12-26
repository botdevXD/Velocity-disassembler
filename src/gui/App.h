#pragma once
#include "analysis/Analyzer.h"
#include "analysis/Database.h"
#include "analysis/Listing.h"
#include "analysis/Program.h"
#include "analysis/Search.h"
#include "analysis/Strings.h"
#include "analysis/TypeNames.h"
#include "core/ThreadPool.h"
#include "decompiler/Decompiler.h"
#include "gui/CodeView.h"
#include "gui/GraphView.h"
#include "gui/Numbers.h"
#include "gui/Theme.h"
#include "image/Image.h"
#include <atomic>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

namespace velocity_dism::gui {

inline constexpr const char* kAppName     = "Velocity Dism";
inline constexpr const char* kDatabaseExt = "veldb";

enum Mode { kGraph, kLinear, kDecompiler };
enum Tab { kSymbols, kStrings, kNames, kSegments };

struct AnalysisResult {
    std::unique_ptr<Image>       image;
    std::unique_ptr<analysis::Program> program;
    std::unique_ptr<analysis::Listing> listing;
    std::unique_ptr<ThreadPool>        pool;
    analysis::AnalyzerStats            stats;
    analysis::PackedFile               packed, packedDebug;
    analysis::Database                 db;
    bool                               restore = false;
    bool                               newDebug = false;
    std::string                        error;
    std::string                        note;
    std::vector<std::string>           importNames, exportNames;
};

struct App {
    std::unique_ptr<Image>       image;
    std::unique_ptr<analysis::Program> program;
    std::unique_ptr<ThreadPool>        pool;
    std::unique_ptr<analysis::Listing> listing;
    std::vector<const analysis::Function*> sortedFns;

    CodeView  disasmView{CodeView::Syntax::Asm};
    CodeView  pseudoView{CodeView::Syntax::C};
    CodeView  hexView{CodeView::Syntax::Hex};
    GraphView graph;
    std::string         pseudocode;
    std::vector<size_t> pseudoRows;
    decomp::Details     details;
    std::string         signature;
    int  selectedFunc = -1;
    VA   selectedFuncVA = 0;
    bool scrollFuncList = false;

    std::vector<int> panes{kGraph};
    size_t           pane = 0;
    bool             paneFocused = false;
    int              focusPane = -1;
    int              lastAsm = kGraph;
    bool             splitPane = false;
    bool             showTabs = false;
    bool             resetLayout = false;

    VA   graphFor = 0;
    VA   graphReveal = 0;
    std::optional<GraphView::Spot> graphSpot;

    struct Place {
        static constexpr RVA kNoFunction = ~RVA(0);
        RVA             fn = kNoFunction;
        RVA             at = 0;
        CodeView::Spot  dis, pseudo;
        GraphView::Spot graph;
        int             mode = kGraph;
        bool operator==(const Place& o) const { return fn == o.fn && dis == o.dis && pseudo == o.pseudo; }
    };
    std::vector<Place> places;
    size_t             place = 0;

    std::vector<std::string> importNames, exportNames;
    int  explorerTab = 0;
    int  inspectorTab = 0;
    bool symbolsDirty = true;
    bool focusFilter = false;

    std::vector<analysis::StringRef> strings;
    std::vector<u32> stringsShown;
    char stringsFind[4096] = "";
    bool stringsScanned = false;
    bool stringsDirty   = false;

    std::vector<analysis::TypeName> typeNames;
    std::vector<u32> typeNamesShown;
    char typeNamesFind[256] = "";
    bool typeNamesReady = false;
    bool typeNamesDirty = false;

    VA   xrefVA = 0;
    std::vector<analysis::Xref> xrefs;
    VA   xrefsOf = ~VA(0);

    std::thread          bgThread;
    std::atomic<bool>    analyzing{false};
    std::atomic<bool>    analysisDone{false};
    AnalysisResult*      pendingResult = nullptr;

    std::string status;
    std::string imagePath;
    std::string sourcePath;
    std::string dbPath;
    analysis::PackedFile packed;
    analysis::PackedFile packedDebug;
    bool        dirty = false;

    enum class Next { None, Open, Close, Exit };
    Next        next = Next::None;
    std::string nextPath;
    bool        askSave = false, askDatabase = false;

    enum class Pdb { None, Found, Other, Unknown };
    Pdb         askPdb = Pdb::None;
    std::string pdbPath;

    struct Comment { VA va = 0, fn = 0; std::string key, text, where; };
    Comment     comment;
    std::vector<decomp::Note> notes;
    bool        openComment = false;
    bool        openRename = false, openGoto = false, openRebase = false, openAbout = false, openMcp = false, openThreads = false;
    VA          renameVA = 0;
    std::string renameFrom;
    std::string renameVariable;

    struct Edits {
        decomp::Tweaks tweaks;
        NumberBases    numbers;
        std::vector<analysis::Database::Number> saved;
    };
    std::map<RVA, Edits> edits;
    NumberBases          asmNumbers;
    std::string          retype;
    std::optional<VA>    toString;

    std::optional<analysis::Query> findText, findValue, findBytes;
    bool searchUp = false;
    bool openText = false, openValue = false, openBytes = false;
    struct Results {
        std::string                          title;
        analysis::Query                      query;
        std::optional<analysis::TextMatcher> text;
        std::vector<analysis::Search::Hit>   hits;
        bool                                 pseudo = false;
        RVA                                  fn = 0;
        std::vector<std::string>             lines;
    };
    std::optional<Results> results;
    ListState              resultsList;
    bool                   focusResults = false;
};
extern App g;

void openFile(const std::string& path, bool lookForDatabase = true);
void openWith(const std::string& path, const std::string& pdb = {});
void askOpen();
void askLoadPdb();
void loadPdb(const std::string& path);
std::string pathText(const std::filesystem::path& path);
void dropFile(const std::string& path);
void reanalyze(const std::string& pdb = {});
void finishAnalysis();
void leave(App::Next what, const std::string& path = {});
void proceed(App::Next what, const std::string& path);
bool saveDatabase(bool as);
bool saveDatabaseTo(const std::string& path, std::string& err);
std::string databaseFor(const std::string& program);
void exportC();
void exportAsm();

const analysis::Function* shownFunction();
std::optional<VA> cursor();
bool jumpTo(VA va, bool remember = true, bool exact = false, bool owner = false);
bool jumpToCode(VA va, bool remember = true);
void jumpToRow(i64 row, int from, int to);
void jumpToLine(RVA fn, i64 line, int from, int to);
std::string listingRow(i64 r);
std::string pseudocodeRow(i64 r);
i64  pseudocodeRows();
NameKind nameKind();
void jumpFromXrefs(VA va);
i64  pseudocodeRowOf(VA va, bool exact = false);
std::vector<u32> pseudocodeRowsOf(VA va);
i64  rowOfStop(VA va);
VA   addressOfPseudo(i64 row);
std::optional<VA> lineStart(i64 row);
const analysis::Function* functionHere();
void xrefsHere();
void syncViews();
bool canStep(int by);
void step(int by);
std::string placeName(int by);
void setMode(size_t pane, int mode);
void showMode(int mode);
void addPane();
std::optional<VA> wordToVA(const std::string& word);
std::optional<VA> parseTarget(const std::string& text);

void askRename(VA va, const std::string& name);
void renameFromView(const std::string& word, int mode);
void renamed();
std::string renameAddress(VA va, const std::string& name);
void commentPseudocode(i64 row);
void commentAddress(VA va);
void setComment(VA va, const std::string& text);
void setNote(VA fn, const std::string& key, const std::string& text);
void commentsChanged();
void toggleString(VA va);
const decomp::Variable* variableNamed(const std::string& word);
void askRename(const decomp::Variable& v);
void setVariable(VA fn, const std::string& key, const std::string& name);
std::string renameVariable(VA fn, const std::string& key, const std::string& name);
decomp::Tweaks tweaksOf(RVA fn);
void rebase(VA base);
void showXrefs(VA va);
void showStop(VA va);
std::optional<VA> addressHere();
std::vector<std::pair<VA, VA>> lineOf(VA va);
std::string askProgram();
void handleCodeEvent(const CodeView::Event& ev, bool pseudo);
void handleGraphEvent(const GraphView::Event& ev);
void switchType(const std::string& variable);

void findNext(analysis::Query::Kind kind);
void findNext(const analysis::Query& q, bool up);
void findAll(const analysis::Query& q);
void findHighlight(bool up);
void findRegister(bool definition);
std::string highlighted();
void lockHighlight(int slot);
bool inPseudocode();
void searchKeys(bool typing);
float searchProgress();
void cancelSearch();
void stopSearch();
std::pair<int, int> matchIn(const App::Results& r, const std::string& row);
std::string resultWhere(size_t i);
std::string resultText(size_t i);
void openResult(size_t i);
void copyResults(size_t from, size_t to);

struct Change {
    Change();
    ~Change();
    Change(const Change&) = delete;
    Change& operator=(const Change&) = delete;
};
void programOpened();
u64  programsOpened();
std::shared_lock<std::shared_mutex> holdProgram();
bool readProgram(const std::atomic<bool>& stop, const std::function<void()>& read);
void interruptDecompiling();
void finishDecompiling();
void stopDecompiling();
struct McpSettings { int port = 13337; bool autostart = false; };
extern McpSettings mcpSettings;
struct AnalysisSettings { int threads = 0; };
extern AnalysisSettings analysisSettings;
struct ViewSettings { std::atomic<bool> unwinds{true}, untangle{true}; };
extern ViewSettings viewSettings;
void changeView(std::atomic<bool>& setting, bool on);
int  threadsHere();
void addSettings();
bool startMcp(std::string& err);
void stopMcp();
int  mcpPort();
std::string mcpAddress();
void serveMcp();

void drawTitleBar();
void drawStatusBar();
void drawPanels();
void drawDialogs();
std::string counted(size_t n);

}
