#pragma once
#include "analysis/Program.h"
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

namespace velocity_dism::decomp {

struct Ty {
    DebugInfo::TypeId id = 0;
    u8   ptrs  = 0;
    bool table = false;
    explicit operator bool() const { return id != 0; }
};

class Types {
public:
    using Kind = DebugInfo::Kind;
    explicit Types(const analysis::Program& prog) : d_(prog.debug()), ptr_(prog.image()->is64() ? 8 : 4) {}

    bool any() const { return d_ != nullptr; }
    const DebugInfo* debug() const { return d_; }

    Kind kind(Ty t) const;
    u64  size(Ty t) const;
    bool isUnsigned(Ty t) const;
    bool scalar(Ty t) const;
    bool isPointer(Ty t) const { return t && kind(t) == Kind::Pointer; }
    bool isUdt(Ty t) const { const Kind k = kind(t); return k == Kind::Struct || k == Kind::Union; }
    Ty   pointee(Ty t) const;
    Ty   pointerTo(Ty t) const { ++t.ptrs; return t; }
    Ty   element(Ty t) const;
    bool same(Ty a, Ty b, int depth = 0) const;
    bool isBase(Ty derived, Ty base) const;
    std::string spell(Ty t, const std::string& name = {}) const;
    std::string enumerator(Ty t, i64 value) const;

    struct Part {
        std::string path;
        Ty   type;
        i64  rest = 0;
        size_t used = 0;
    };
    struct Want { int w = 0; bool fp = false; Ty type; };
    using Index = std::function<std::string(const std::vector<size_t>& which, u64 size, i64 k)>;
    std::vector<Part> parts(Ty object, i64 off, const std::vector<u64>& scales, const Want& want, const Index& index) const;
    const Part* exact(const std::vector<Part>& p, const Want& want, size_t terms) const;

private:
    struct Down { std::vector<Part> parts; };
    void descend(Ty object, i64 off, std::vector<size_t> left, const std::string& path, const std::string& bases, Ty top,
                 const std::vector<u64>& scales, const Want& want, const Index& index, std::vector<Part>& out, int depth) const;
    const std::vector<DebugInfo::Member>& members(DebugInfo::TypeId id) const;
    const DebugInfo::Virtual* virtualAt(DebugInfo::TypeId id, u64 off, int depth = 0) const;
    const DebugInfo::Type& info(DebugInfo::TypeId id) const;

    const DebugInfo* d_;
    int ptr_;
    mutable std::unordered_map<DebugInfo::TypeId, std::vector<DebugInfo::Member>>  members_;
    mutable std::unordered_map<DebugInfo::TypeId, std::vector<DebugInfo::Virtual>> virtuals_;
    mutable std::unordered_map<DebugInfo::TypeId, DebugInfo::Type> info_;
};

}
