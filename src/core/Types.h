#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace velocity_dism {

using u8  = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using i8  = std::int8_t;
using i16 = std::int16_t;
using i32 = std::int32_t;
using i64 = std::int64_t;

using VA  = std::uint64_t;
using RVA = std::uint64_t;

static constexpr VA kInvalidVA = ~0ull;

enum class Bitness : u8 { Bits32 = 32, Bits64 = 64 };

inline const char* bitnessName(Bitness b) {
    return b == Bitness::Bits64 ? "x86-64" : "x86-32";
}

}
