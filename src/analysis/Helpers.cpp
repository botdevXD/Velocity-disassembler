#include "analysis/Helpers.h"
#include <array>
#include <cstring>
#include <vector>

namespace velocity_dism::analysis {

struct Shape {
    Helper      kind;
    const char* name;
    const char* bytes;
};

static constexpr Shape kShapes[] = {
    {Helper::Mul, "__allmul", "8B4424088B4C24100BC88B4C240C75098B442404F7E1C21000"},
    {Helper::SDiv, "__alldiv", "57565333FF8B4424140BC07D14478B542410F7D8F7DA83D800"},
    {Helper::SMod, "__allrem", "535733FF8B4424100BC07D14478B54240CF7D8F7DA83D800"},
    {Helper::UDiv, "__aulldiv", "53568B4424180BC075188B4C24148B44241033D2F7F18BD88B44240CF7F1"},
    {Helper::UMod, "__aullrem", "538B4424140BC075188B4C24108B44240C33D2F7F18B442408F7F18BC233D2"},
    {Helper::SDivMod, "__alldvrm", "57565533FF33ED8B4424140BC07D1547458B542410F7D8F7DA83D800"},
    {Helper::UDivMod, "__aulldvrm", "568B4424140BC075288B4C24108B44240C33D2F7F18BD88B442408F7F1"},
    {Helper::Shl, "__allshl", "80F94073??80F92073060FA5C2D3E0C3"},
    {Helper::Sar, "__allshr", "80F94073??80F92073060FADD0D3FAC3"},
    {Helper::Shr, "__aullshr", "80F94073??80F92073060FADD0D3EAC3"},
    {Helper::ToDouble, "__ltod3", "F605????????207511C5F96EC1C4E37922C20162F1FE08E6C0C3"},
    {Helper::ToDouble, "__ltod3", "833D????????067C11C5F96EC1C4E37922C20162F1FE08E6C0C3"},
    {Helper::ToDouble, "__ltod3", "0F57C9F20F2ACA0F57C0F20F2AC1C1E91FF20F590D"},
    {Helper::ToFloat, "__ltof3", "F605????????207511C5F96EC1C4E37922C20162F1FC085BC0C3"},
    {Helper::ToFloat, "__ltof3", "833D????????067C11C5F96EC1C4E37922C20162F1FC085BC0C3"},
    {Helper::UToDouble, "__ultod3", "F605????????207511C5F96EC1C4E37922C20162F1FE087AC0C3"},
    {Helper::UToDouble, "__ultod3", "833D????????067C11C5F96EC1C4E37922C20162F1FE087AC0C3"},
    {Helper::UToDouble, "__ultod3", "0F57C0F20F2AC1C1E91FF20F5804CD????????85D2741F0F57C9F20F2ACA"},
    {Helper::UToFloat, "__ultof3", "F605????????207511C5F96EC1C4E37922C20162F1FF087AC0C3"},
    {Helper::UToFloat, "__ultof3", "833D????????067C11C5F96EC1C4E37922C20162F1FF087AC0C3"},
    {Helper::FromDouble, "__dtol3", "F605????????207515C5FA7EC062F1FD087AC0C5F97EC0C4E37916C201C3"},
    {Helper::FromDouble, "__dtol3", "833D????????067C15C5FA7EC062F1FD087AC0C5F97EC0C4E37916C201C3"},
    {Helper::FromDouble, "__dtol3", "B905000000F20F102D"},
    {Helper::UFromDouble, "__dtoul3", "F605????????207515C5FA7EC062F1FD0878C0C5F97EC0C4E37916C201C3"},
    {Helper::UFromDouble, "__dtoul3", "833D????????067C15C5FA7EC062F1FD0878C0C5F97EC0C4E37916C201C3"},
    {Helper::UFromDouble, "__dtoul3", "83C4F8F20F1104248B54240483C40881FA0000E0417307F20F2CC033D2C3"},
    {Helper::UFromDouble, "__dtoul3", "B904000000F20F102D"},
    {Helper::FromFloat, "__ftol3", "F605????????207516C4E27918C062F17D087AC0C5F97EC0C4E37916C201C3"},
    {Helper::FromFloat, "__ftol3", "833D????????067C1AB801000000C5F992C862F17D897AC0C5F97EC0C4E37916C201C3"},
    {Helper::FromFloat, "__ftol3", "B903000000F20F102D"},
    {Helper::UFromFloat, "__ftoul3", "F605????????207516C4E27918C062F17D0878C0C5F97EC0C4E37916C201C3"},
    {Helper::UFromFloat, "__ftoul3", "833D????????067C1AB801000000C5F992C862F17D8978C0C5F97EC0C4E37916C201C3"},
    {Helper::UFromFloat, "__ftoul3", "660F7EC03D0000004F7307F30F2CC033D2C3"},
    {Helper::UFromFloat, "__ftoul3", "B902000000F20F102D"},
    {Helper::NarrowFromDouble, "__dtoui3", "833D????????067C0762F17F0878C0C3"},
    {Helper::NarrowFromFloat, "__ftoui3", "833D????????067C0762F17E0878C0C3"},
    {Helper::NarrowFromReal, "__ftoi2", "833D????????027C0883EC04DB0C2458C3"},
    {Helper::FromReal, "__ftol2", "833D????????027C158BCC83C4F883E4F8DD0C248B04248B5424048BE1C3"},
    {Helper::FromReal, "__ftol2", "558BEC83EC2083E4F0D9C0D9542418DF7C2410DF6C2410"},
    {Helper::FromReal, "__ftol2_sse", "833D????????007437558BEC83EC0883E4F8DD1C24F20F2C0424C9C3"},
};

struct Ready {
    const Shape*    shape;
    std::vector<u8> bytes, mask;
};

static const std::array<std::vector<Ready>, 256>& ready() {
    static const auto all = [] {
        std::array<std::vector<Ready>, 256> r;
        const auto digit = [](char c) { return static_cast<u8>(c <= '9' ? c - '0' : c - 'A' + 10); };
        for (const Shape& s : kShapes) {
            Ready x{&s, {}, {}};
            for (const char* p = s.bytes; *p; p += 2) {
                x.mask.push_back(*p != '?');
                x.bytes.push_back(*p == '?' ? 0 : static_cast<u8>(digit(p[0]) << 4 | digit(p[1])));
            }
            r[x.bytes[0]].push_back(std::move(x));
        }
        return r;
    }();
    return all;
}

HelperInfo helperAt(const Image& img, VA va) {
    if (img.is64()) return {};
    const auto& all = ready();
    for (int hop = 0; hop < 2; ++hop) {
        const u8* p = img.ptrFromVA(va);
        if (!p) return {};
        for (const Ready& r : all[*p]) {
            if (!img.vaInImage(va, r.bytes.size())) continue;
            bool same = true;
            for (size_t i = 0; i < r.bytes.size() && same; ++i) same = !r.mask[i] || p[i] == r.bytes[i];
            if (same) return {r.shape->kind, r.shape->name};
        }
        if (*p != 0xE9 || !img.vaInImage(va, 5)) return {};
        i32 by;
        std::memcpy(&by, p + 1, 4);
        va = static_cast<u32>(va + 5 + static_cast<i64>(by));
    }
    return {};
}

Helper helperNamed(const char* name) {
    static constexpr struct { const char* name; Helper kind; } kNames[] = {
        {"__muldi3", Helper::Mul}, {"__divdi3", Helper::SDiv}, {"__moddi3", Helper::SMod}, {"__udivdi3", Helper::UDiv}, {"__umoddi3", Helper::UMod},
    };
    if (name) for (const auto& n : kNames) if (std::strcmp(n.name, name) == 0) return n.kind;
    return Helper::None;
}

}
