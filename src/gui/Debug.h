#pragma once
#include "analysis/Database.h"
#include "debugger/Debugger.h"
#include "gui/CodeView.h"
#include <functional>
#include <string>
#include <vector>

namespace velocity_dism::gui {

struct DebugSettings { int stopAt = 0; bool exceptions = true; };
extern DebugSettings debugSettings;

struct DebugHooks {
    std::function<std::vector<debugger::Process>()> processes;
    std::function<bool(const debugger::Launch&)>    allowed;
};
extern DebugHooks debugHooks;

debugger::Debugger& debug();
void serveDebugger();
void debugKeys();
void stopDebugger();
void debugOpened();
void debugClosed();

void drawDebugMenu();
void drawDebugEntries();
void drawDebugger();
void drawDebugStart();
void drawDebugAttach();
void drawDebugEdit();

bool startDebugging(const debugger::Launch& what);
void toggleBreakpoint(VA va);
void addWatch(VA va, debugger::Kind kind, int size);
void runToCursor();
void stepLine(debugger::Go how);

RowMark debugMark(VA va);
RowMark listingMark(i64 row);
RowMark pseudocodeMark(i64 row);

std::optional<VA>  localOf(u64 address);
std::optional<u64> liveOf(VA va);
std::string describe(u64 value);
std::optional<u64> parseLive(const std::string& text, bool exact = false);

bool        debuggerWorks();
bool        debugStopped();
std::string debugStatus();
std::vector<analysis::Database::Point> savedBreakpoints();
void loadBreakpoints(const std::vector<analysis::Database::Point>& all);

}
