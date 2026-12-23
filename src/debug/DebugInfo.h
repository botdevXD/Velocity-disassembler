#pragma once
#include "core/ThreadPool.h"
#include "core/Types.h"
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace velocity_dism {

class Image;
class DebugInfo;
namespace pdb { std::shared_ptr<DebugInfo> read(const std::string& path, const Image& image, ThreadPool& pool, std::string& err); }

class DebugInfo {
public:
    using TypeId = u32;

    struct Local {
        u32 name = 0;
        TypeId type = 0;
        i32 offset = 0;
        u16 reg = 0;
        bool param = false;
    };
    struct Function {
        u32 rva = 0, size = 0;
        TypeId type = 0;
        u32 name = 0;
        u32 firstLocal = 0, locals = 0;
    };
    struct Global {
        u32 rva = 0;
        TypeId type = 0;
        u32 name = 0;
    };

    enum class Kind : u8 { None, Void, Int, Float, Bool, Char, Pointer, Array, Struct, Union, Enum, Function, Bits };
    struct Type {
        Kind   kind = Kind::None;
        TypeId id = 0;
        u64    size = 0;
        TypeId of = 0;
        bool   uns = false, isConst = false, isVolatile = false;
        bool   complete = true;
        u8     bit = 0, bits = 0;
        std::string name;
    };
    struct Member {
        std::string name;
        TypeId type = 0;
        u64    offset = 0;
        bool   base = false;
        bool   vtable = false;
    };
    struct Prototype {
        TypeId ret = 0, cls = 0, self = 0;
        std::vector<TypeId> args;
        u8     call = 0;
        bool   variadic = false;
        bool   cxxReturn = false;
    };

    struct Virtual {
        std::string name;
        TypeId type = 0;
        u32    offset = 0;
    };

    const std::vector<Function>& functions() const { return funcs_; }
    const std::vector<Global>&   globals()   const { return globals_; }
    const Function* functionAt(u32 rva) const;
    const Global*   globalAt(u32 rva) const;
    const Global*   globalOver(u32 rva) const;
    const char*     text(u32 name) const { return pool_.data() + name; }
    const Local*    locals(const Function& f) const { return locals_.data() + f.firstLocal; }
    std::vector<std::string> paramNames(const Function& f) const;

    size_t                   typeCount() const { return at_.size(); }
    TypeId                   firstType() const { return first_; }
    Type                     type(TypeId id) const;
    std::vector<Member>      members(TypeId id) const;
    std::vector<std::pair<std::string, i64>> values(TypeId id) const;
    std::vector<Virtual>     virtuals(TypeId id) const;
    std::optional<Prototype> prototype(TypeId id) const;
    std::string              spell(TypeId id, const std::string& name = {}) const;

    const std::string& source() const { return source_; }
    std::vector<std::pair<u32, std::string>> symbols() const;
    std::vector<u32> starts() const;

    std::vector<u8> save() const;
    static std::shared_ptr<DebugInfo> load(std::span<const u8> data, std::string& err);

private:
    friend class PdbReader;
    friend std::shared_ptr<DebugInfo> pdb::read(const std::string&, const Image&, ThreadPool&, std::string&);
    struct Public { u32 rva = 0, name = 0; bool function = false; };

    struct Rec { u16 leaf = 0; const u8* p = nullptr; const u8* end = nullptr; };
    Rec  record(TypeId id) const;
    bool index(std::string& err);
    TypeId definition(TypeId id) const;
    std::string spell(TypeId id, const std::string& name, int depth) const;
    Type type(TypeId id, int depth) const;
    struct Fields { std::vector<Member> members; std::vector<std::pair<std::string, i64>> values; std::vector<Virtual> virtuals; };
    void fields(TypeId list, Fields& out, int depth) const;
    Fields fields(TypeId id) const;

    std::string            source_;
    std::vector<Function>  funcs_;
    std::vector<Global>    globals_;
    std::vector<Public>    publics_;
    std::vector<Local>     locals_;
    std::vector<char>      pool_{0};
    std::vector<u8>        types_;
    TypeId                 first_ = 0x1000;
    std::vector<u32>       at_;
    std::vector<std::pair<u64, TypeId>> defs_;
};

namespace pdb {

struct Id {
    u8          guid[16] = {};
    u32         age = 0;
    std::string path;
};
std::optional<Id> idOf(const std::string& program);
bool matches(const std::string& pdb, const Id& id);
std::string findFor(const std::string& program);

std::shared_ptr<DebugInfo> read(const std::string& path, const Image& image, ThreadPool& pool, std::string& err);

}
}
