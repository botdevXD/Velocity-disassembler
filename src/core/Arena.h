#pragma once
#include "core/Types.h"
#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <type_traits>
#include <vector>

namespace velocity_dism {

class Arena {
public:
    template <class T>
    std::span<T> take(size_t n) {
        static_assert(std::is_trivially_destructible_v<T> && alignof(T) <= 16);
        if (!n) return {};
        const size_t bytes = n * sizeof(T);
        size_t at = (used_ + alignof(T) - 1) & ~(alignof(T) - 1);
        if (at + bytes > size_) {
            const size_t room = std::max(bytes, kChunk);
            chunks_.push_back(std::make_unique_for_overwrite<std::byte[]>(room));
            size_ = room;
            at = 0;
        }
        used_ = at + bytes;
        return {reinterpret_cast<T*>(chunks_.back().get() + at), n};
    }

    template <class T>
    std::span<T> copy(const T* from, size_t n) {
        const std::span<T> to = take<T>(n);
        std::uninitialized_copy_n(from, n, to.data());
        return to;
    }

private:
    static constexpr size_t kChunk = 4u << 20;
    std::vector<std::unique_ptr<std::byte[]>> chunks_;
    size_t used_ = 0, size_ = 0;
};

}
