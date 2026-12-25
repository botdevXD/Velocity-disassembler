#pragma once
#include "decompiler/Decompiler.h"
#include "decompiler/Flow.h"
#include "decompiler/Structurer.h"
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace velocity_dism::decomp {

struct CType {
    int  w = 0;
    bool fp = false, uns = false;
    char vec = 0;
    int  elem = 0;
    bool elemFp = false;
    Ty   ty;
    u64  step = 0;
    bool ptr() const { return elem != 0; }
    u64  stride() const { return elem > 0 ? (u64)elem : step; }
};

class Printer {
public:
    Printer(const Flow& f, const Tweaks& tweaks) : f_(f), tweaks_(tweaks) {}
    std::string run();
    std::vector<Variable> variables() const;
    std::vector<Field>    fields() const;
    const std::vector<std::pair<VA, u32>>& places() const { return places_; }
    struct Main { u32 row = 0; VA ea = 0; bool ret = false; };
    const std::vector<Main>& mains() const { return mains_; }
    const std::vector<std::pair<u32, std::string>>& declared() const { return declared_; }
    u32                   head() const { return head_; }
    u32                   body() const { return body_; }
    std::vector<Arg>      args() const;
    std::string           returnType() const { return isBool_ ? "bool" : typeName(ret_); }
    std::string           returnWhere() const;

private:
    struct Text { std::string s; int prec = 16; CType t; bool lit = false; CType first; bool small = false; };
    enum Hint { kAny, kSigned, kUnsigned, kWiden };

    struct Facts {
        int  w = 0, fpDef = 0, fpUse = 0, fpSame = 0, intUse = 0, uns = 0, sgn = 0;
        int  vecPs = 0, vecPd = 0, vecInt = 0;
        std::map<int, int> deref;
        int  derefFp = 0, derefPlain = 0;
        bool base = false, given = false;
        bool real() const { return fpDef || (fpUse && (!intUse || (given && fpSame > intUse))); }
        std::vector<ir::ExprPtr> from;
        std::vector<Ty> passed;
    };
    struct Name { std::string s, key; CType t; std::string note; int order = 0; int arg = -1; bool used = false; int array = 0; bool fixed = false, text = false; };

    void study();
    void findCopies();
    void settleCopies(const std::vector<int>& cls);
    bool floatAt(const ir::ExprPtr& addr, int w) const;
    struct Moved { ir::Stmt* st = nullptr; int group = -1; };
    std::vector<Moved> moved_;
    std::vector<std::vector<int>> groups_;
    bool readOnly(const ir::ExprPtr& e) const;
    bool lettersAt(const ir::ExprPtr& e) const;
    std::string bitsOf(const std::string& name, int w) const { return w == 4 ? "LODWORD(" + name + ")" : "*(" + memName(w, kAny, false) + " *)&" + name; }
    void number(const Seq& s);
    void seen(const ir::ExprPtr& e);
    void nameAll();
    void setKeys(const std::vector<int>& cls, const std::unordered_map<int, int>& argOf);
    void applyNames();
    void settleTypes(const std::vector<int>& cls);
    CType typeFrom(const Facts& f, const std::function<CType(const ir::ExprPtr&)>& of) const;
    CType quick(const ir::ExprPtr& e) const;

    Text expr(const ir::ExprPtr& e, Hint h = kAny, int trunc = 0);
    Text var(const ir::ExprPtr& e, Hint h, int trunc);
    Text constant(const ir::ExprPtr& e, Hint h, bool bits = false);
    Text address(const ir::ExprPtr& e);
    Text single(const ir::ExprPtr& e, Text x) const;
    CType wholeType(ir::ExprPtr e) const;
    Text load(const ir::ExprPtr& addr, int w, bool fp, Hint h);
    Text binary(const ir::ExprPtr& e, Hint h, int trunc);
    Text compare(const ir::ExprPtr& e, bool asCond);
    Text truth(const ir::ExprPtr& e);
    Text vectorArg(const ir::ExprPtr& e, const std::string& fn);
    Text pointerAdd(const ir::ExprPtr& e, bool& done);
    Text castExpr(const ir::ExprPtr& e, Hint h, int trunc);
    Text call(const ir::ExprPtr& e, bool wantsResult);
    Text pointed(Text x, char kind) const;
    std::optional<Text> shortText(const ir::ExprPtr& e) const;
    std::string textKinds(const ir::ExprPtr& format) const;
    Text cast(Text x, const std::string& type, CType t) const;
    Text into(const ir::ExprPtr& e, const CType& to);
    Text stackRef(i64 off);
    void rebase(std::vector<ir::ExprPtr>& terms) const;

    struct Object {
        Ty type;
        ir::ExprPtr base;
        std::string name;
        i64 off = 0;
        i64 index = 0;
        std::vector<ir::ExprPtr> each;
        std::vector<ir::ExprPtr> vars;
        std::vector<u64> scales;
    };
    std::optional<Object> object(const ir::ExprPtr& addr, bool names) const;
    std::vector<Types::Part> parts(const Object& o, const Types::Want& want, bool text);
    std::string objectText(const Object& o, const std::string& path);
    std::optional<Text> typedLoad(const ir::ExprPtr& addr, int w, bool fp);
    std::optional<Text> typedAddress(const ir::ExprPtr& addr, Ty want);
    CType typedQuick(const ir::ExprPtr& e) const;
    CType ctype(Ty t) const;
    bool  same(const CType& a, const CType& b) const;
    std::string declare(const CType& t, const std::string& name) const;
    std::string piece(const std::string& whole, int size, i64 off, int w, Hint h) const;
    std::string enumText(Ty t, const ir::ExprPtr& e) const;
    const Proto* prototype(const ir::Expr& call) const;
    Text argument(const ir::ExprPtr& a, const Param& p);
    bool typedArgs(const ir::ExprPtr& call, const Proto& p, std::string& args);

    std::string ref(VA va, int width = 0) const { return f_.prog.marked(va, f_.prog.refName(va, width)); }
    std::string name(VA va) const { return f_.prog.marked(va, f_.prog.nameForVA(va)); }

    std::string paren(const Text& t, int prec) const { return t.prec < prec ? "(" + t.s + ")" : t.s; }
    std::string assign(const ir::Stmt& s);
    std::string statement(const ir::Stmt& s);
    bool        throws(const ir::Stmt& s) const;
    u64         rawFrom(const std::vector<ir::ExprPtr>& args, const char* kinds) const;
    std::string thrown(const ir::Stmt& s);
    u64         raw_ = 0;
    std::string signature(const std::string& name);
    void        print(const Seq& s, int depth);
    void here(const ir::Stmt* s);
    std::string caughtBy(const ir::Stmt& s);
    std::string clause(const analysis::Guard& g, const std::string& into) const;
    const ir::Stmt* caught_ = nullptr;
    void here(const std::vector<const ir::Stmt*>& all);
    std::vector<std::pair<VA, u32>> places_;
    std::vector<Main> mains_;
    u32 row_ = 0, head_ = 0, body_ = 0;
    std::vector<std::pair<u32, std::string>> declared_;
    void        line(int depth, const std::string& s);

    std::string typeName(const CType& t) const;
    static std::string intName(int w, bool uns);
    static std::string memName(int w, Hint h, bool fp);
    std::string locName(int loc, int w) const;
    std::string argName(int i) const;
    std::string ownArgName(int i) const;
    std::map<u64, int> tables_;
    std::set<u64> single_;
    std::string stackNote(i64 off) const;

    const Flow&                       f_;
    const Types&                      types_ = f_.types;
    mutable std::unordered_map<u64, std::optional<Proto>> protos_;
    const Tweaks&                     tweaks_;
    std::vector<Variable>             vars_;
    std::vector<std::string>          argNames_;
    std::unique_ptr<Structurer>       str_;
    std::unordered_map<int, Facts>    facts_;
    std::map<i64, Facts>              slotFacts_;
    std::map<std::pair<bool, i64>, std::map<std::pair<i64, int>, Field>> fields_;
    std::unordered_map<int, Name>     names_;
    std::map<i64, Name>               slotNames_;
    std::unordered_map<int, int>      firstSeen_;
    std::vector<int>                  order_;
    std::unordered_map<int, std::string> loopNames_;
    int                               nArgs_ = 0;
    CType                             ret_;
    bool                              isBool_ = false;
    std::string                       out_;
};

}
