#pragma once
#include "analysis/Cfg.h"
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

class Program {
public:
    explicit Program(Image* img) : image_(img) {}

    Image* image() const { return image_; }

    void setDebug(std::shared_ptr<const DebugInfo> debug);
    const DebugInfo* debug() const { return debug_.get(); }
    std::shared_ptr<const DebugInfo> sharedDebug() const { return debug_; }

    std::map<VA, Function>&       functions()       { return funcs_; }
    const std::map<VA, Function>& functions() const { return funcs_; }

    Function*       function(VA entry);
    const Function* function(VA entry) const;
    bool            isFunctionStart(VA va) const { return funcs_.count(va) != 0; }

    std::string nameForVA(VA va) const;
    std::string fullName(VA va) const;
    std::string defaultName(VA entry) const;
    static std::string shown(const std::string& symbol);
    std::string symbolName(VA va) const;
    std::string marked(VA va, std::string name) const;

    std::string rename(VA va, const std::string& name);
    bool        hasName(VA va) const { return names_.count(image_->vaToRVA(va)) != 0; }
    std::optional<VA> named(const std::string& name) const;
    const std::map<RVA, std::string>& names() const { return names_; }
    void        setNames(const std::map<RVA, std::string>& names);

    void setXrefs(std::vector<XrefRec> sorted) { xrefs_ = std::move(sorted); }
    const std::vector<XrefRec>& xrefs() const { return xrefs_; }
    std::vector<Xref> xrefsTo(VA va) const;
    std::string where(VA va) const;

    void setDataItems(std::vector<DataItem> items);
    const std::vector<DataItem>& dataItems() const { return data_; }
    u8   accessAt(VA va) const;
    void buildCodeMap();
    void markCode(const Function& fn);
    bool isCodeByte(VA va) const;
    const std::vector<u64>& codeMap() const { return codeMap_; }

    std::optional<StringLit> stringAt(VA va, size_t minLen = 4) const;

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
    void rebase(VA newBase);

private:
    Image*                                image_ = nullptr;
    std::shared_ptr<const DebugInfo>            debug_;
    std::map<VA, Function>                      funcs_;
    void setName(RVA rva, const std::string& name);
    std::string pretty(const char* symbol, bool full) const;
    std::string plainName(VA va, const char* symbol) const;
    std::map<RVA, std::string>                  names_;
    std::unordered_map<std::string, RVA>        byName_;
    std::vector<XrefRec>                        xrefs_;
    std::vector<DataItem>                       data_;
    std::vector<u64>                            codeMap_;
};

}
