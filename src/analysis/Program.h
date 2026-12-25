#pragma once
#include "analysis/Cfg.h"
#include "analysis/FunctionMap.h"
#include "core/ZeroVector.h"
#include "analysis/Guards.h"
#include "analysis/Rtti.h"
#include "core/Arena.h"
#include "core/Raw.h"
#include "debug/DebugInfo.h"
#include "image/Image.h"
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace velocity_dism::analysis {

enum : u8 { kAcc1 = 1, kAcc2 = 2, kAcc4 = 4, kAcc8 = 8, kAcc16 = 16, kAccAddr = 32,
            kAccWrite = 64 };

struct DataItem {
    u32 rva    = 0;
    u8  access = 0;
};

struct StringLit {
    std::string text;
    bool        wide  = false;
    size_t      bytes = 0;
};

std::string escapeC(const std::string& s);
std::string unescapeC(const std::string& s);
std::string cleanComment(const std::string& s);

class Program {
public:
    explicit Program(Image* img) : image_(img) {}

    Image* image() const { return image_; }

    void setDebug(std::shared_ptr<const DebugInfo> debug);
    const DebugInfo* debug() const { return debug_.get(); }
    std::shared_ptr<const DebugInfo> sharedDebug() const { return debug_; }

    FunctionMap&       functions()       { return funcs_; }
    const FunctionMap& functions() const { return funcs_; }
    Arena&             arena(size_t i) { return *arenas_[i]; }
    void               addArenas(size_t n) { for (size_t i = 0; i < n; ++i) arenas_.push_back(std::make_unique<Arena>()); }

    Function*       function(VA entry);
    const Function* function(VA entry) const;
    bool            isFunctionStart(VA va) const { return funcs_.count(va) != 0; }

    std::string nameForVA(VA va) const;
    std::string fullName(VA va) const;
    std::string unnamed(VA entry) const;
    std::string defaultName(VA entry) const;
    static std::string shown(const std::string& symbol);
    std::string symbolName(VA va) const;
    std::string marked(VA va, std::string name) const;

    std::string rename(VA va, const std::string& name);
    bool        hasName(VA va) const { return names_.count(image_->vaToRVA(va)) != 0; }
    std::optional<VA> named(const std::string& name) const;
    const std::map<RVA, std::string>& names() const { return names_; }
    void        setNames(const std::map<RVA, std::string>& names);

    void setComment(RVA rva, const std::string& text);
    void setComments(const std::map<RVA, std::string>& all);
    const std::map<RVA, std::string>& comments() const { return comments_; }
    const std::string* comment(VA va) const;

    void setXrefs(RawVector<XrefRec> sorted) { xrefs_ = std::move(sorted); }
    const RawVector<XrefRec>& xrefs() const { return xrefs_; }
    std::vector<Xref> xrefsTo(VA va) const;
    std::span<const XrefRec> refsTo(VA va) const;
    bool canLabel(VA va) const;
    std::string where(VA va) const;

    void setGuards(std::vector<Guarded> guards);
    std::vector<Guarded>& guards() { return guards_; }
    const Guarded* guardsOf(const Function& fn) const;
    const Function* ownerOf(const Function& fn) const;
    void setRtti(Rtti rtti);
    const Rtti& rtti() const { return rtti_; }
    const RttiField* rttiAt(u32 rva) const;

    void setDataItems(RawVector<DataItem> sorted) { data_ = std::move(sorted); }
    const RawVector<DataItem>& dataItems() const { return data_; }
    u8   accessAt(VA va) const;
    void clearCodeMap() { codeMap_.reset(image_->imageSize() / 64 + 1); }
    void markCode(u32 from, u32 to);
    bool isCodeByte(VA va) const;
    const ZeroVector<u64>& codeMap() const { return codeMap_; }

    struct MadeString { u32 bytes = 0; bool wide = false; };
    std::string makeString(VA va);
    bool        dropString(VA va);
    const std::map<RVA, MadeString>& madeStrings() const { return strings_; }
    void        setMadeStrings(const std::map<RVA, MadeString>& all);
    const std::pair<const RVA, MadeString>* madeStringAt(VA va) const;

    std::optional<StringLit> stringAt(VA va, size_t minLen = 4) const;
    std::optional<StringLit> shortStringAt(VA va) const;
    std::string quotedAt(VA va) const;

    std::string refName(VA va, int loadWidth = 0, bool full = false) const;
    int         dataWidth(VA va) const;
    std::optional<VA> resolveName(const std::string& name) const;

    bool neverReturns(VA target) const;
    bool namedNoReturn(VA target) const;
    char returnKind(VA target) const;
    char importReturn(VA va) const;
    const char* importName(VA va) const;

    const Function* functionContaining(VA va) const;

    size_t functionCount() const { return funcs_.size(); }
    void rebase(VA newBase, ThreadPool* pool = nullptr);

private:
    Image*                                image_ = nullptr;
    std::shared_ptr<const DebugInfo>            debug_;
    std::vector<std::unique_ptr<Arena>>         arenas_;
    FunctionMap                                 funcs_;
    void setName(RVA rva, const std::string& name);
    BasicBlock* unlabelled(VA va, const Function*& fn) const;
    std::string pretty(const char* symbol, bool full) const;
    std::string plainName(VA va, const char* symbol) const;
    std::map<RVA, std::string>                  names_;
    std::unordered_map<std::string, RVA>        byName_;
    std::map<RVA, std::string>                  comments_;
    std::map<RVA, MadeString>                   strings_;
    std::optional<MadeString> textFrom(RVA rva) const;
    StringLit textOf(RVA rva, const MadeString& s) const;
    RawVector<XrefRec>                          xrefs_;
    RawVector<DataItem>                         data_;
    Rtti                                        rtti_;
    std::vector<Guarded>                        guards_;
    ZeroVector<u64>                             codeMap_;
};

}
