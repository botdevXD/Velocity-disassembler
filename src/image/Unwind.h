#pragma once
#include "core/Types.h"
#include <vector>

namespace velocity_dism::unwind {

u64 uleb(const u8*& p, const u8* end);
i64 sleb(const u8*& p, const u8* end);

struct Memory {
    const u8* data = nullptr;
    u64       size = 0, base = 0;
    int       ptr = 8;
};

u64 value(const Memory& m, const u8*& p, u8 encoding);
struct Site {
    u64 from = 0, to = 0, pad = 0;
    std::vector<i64> filters;
};
struct Table {
    std::vector<Site> sites;
    u64 types = 0;
    u8  coding = 0xFF;
};
bool sites(const Memory& m, u64 function, u64 table, Table& out);
u64  typeAt(const Memory& m, const Table& t, i64 filter, bool& slot);

void landingPads(const Memory& m, u64 function, u64 table, std::vector<u32>& out);

struct Frame {
    u64  begin = 0, size = 0, table = 0;
    bool middle = false;
};
void frames(const Memory& m, u64 from, u64 to, std::vector<Frame>& out);

}
