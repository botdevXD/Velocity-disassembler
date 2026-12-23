#include "sig_maker/sig_maker.cpp"
#include "sigs.h"

static size_t matches(const Pattern& p, const uint8_t* image, size_t size, uint64_t* first) {
    size_t n = 0;
    for (size_t i = 0; i + p.size() <= size && n < 2; ++i) {
        size_t k = 0;
        while (k < p.size() && !((image[i + k] ^ p.bytes[k]) & p.mask[k])) ++k;
        if (k == p.size() && !n++) *first = i;
    }
    return n;
}

SignatureCheck checkSignatures(const VdApi* api, const std::vector<uint64_t>& at, const uint8_t* image, size_t size, uint64_t base) {
    SignatureCheck r;
    vd = api;
    for (size_t i = 0; i < at.size() && r.wrong.empty(); ++i) {
        Options o;
        o.addresses = i % 5 != 0;
        o.numbers = i % 3 != 0;
        Pattern p, q;
        std::string problem;
        if (!make(at[i], kLongest, o, p, problem)) {
            ++r.none;
            uint64_t first = 0;
            if (p.size() >= 4 && matches(p, image, size, &first) == 1) r.wrong = "none for " + hex(at[i]) + " although there is one: " + problem;
            continue;
        }
        ++r.made;
        r.total += p.size();
        r.longest = std::max(r.longest, p.size());
        uint64_t first = 0;
        if (matches(p, image, size, &first) != 1 || base + first != at[i]) r.wrong = "not the only place for " + hex(at[i]) + ": " + written(p, 0);
        if (p.mask.back() != 0xFF) r.wrong = "ends with open bytes: " + written(p, 0);
        Pattern shorter = p;
        shorter.resize(p.size() - 1);
        if (std::count(shorter.mask.begin(), shorter.mask.end(), 0xFF) >= 4 && matches(shorter, image, size, &first) < 2) r.wrong = "could be shorter: " + written(p, 0);
        for (int f = 0; f < 4; ++f)
            if (!parse(written(p, f), q) || q.bytes != p.bytes || q.mask != p.mask) r.wrong = "not the same after writing and reading: " + written(p, f);
    }
    return r;
}

std::string checkPatterns() {
    const struct { const char* text; std::vector<int> want; } all[] = {
        {"48 8B ? ? E8", {0x48, 0x8B, -1, -1, 0xE8}}, {"48 8b ?? ?? e8", {0x48, 0x8B, -1, -1, 0xE8}}, {"488B????E8", {0x48, 0x8B, -1, -1, 0xE8}}, {"0x48, 0x8B, -1, 0xE8", {0x48, 0x8B, -1, 0xE8}},
        {"{ 0x48, -1 }", {0x48, -1}}, {"\\x48\\x8B\\x00 xx?", {0x48, 0x8B, -1}}, {"\\x48\\x8B", {0x48, 0x8B}}, {"\\x48\\x8B x", {}}, {"", {}}, {"zz", {}}, {"48 8", {0x48, 0x08}}, {"?", {-1}}, {"  90  ", {0x90}}, {"\\x", {}}, {"\\x4", {}}, {"0x", {}}};
    for (const auto& t : all) {
        Pattern p;
        const bool ok = parse(t.text, p);
        bool same = ok == !t.want.empty() && (!ok || p.size() == t.want.size());
        for (size_t i = 0; same && ok && i < p.size(); ++i) same = t.want[i] < 0 ? p.mask[i] == 0 : p.mask[i] == 0xFF && p.bytes[i] == t.want[i];
        if (!same) return std::string("\"") + t.text + "\" is read wrong";
    }
    Pattern p;
    if (!parse("4? ?B", p) || p.mask != std::vector<uint8_t>{0xF0, 0x0F} || p.bytes != std::vector<uint8_t>{0x40, 0x0B}) return "half bytes are read wrong";
    return {};
}
