#pragma once
#include <memory>
#include <new>
#include <utility>
#include <vector>

namespace velocity_dism {

template <class T>
struct RawAllocator : std::allocator<T> {
    template <class U> struct rebind { using other = RawAllocator<U>; };
    RawAllocator() = default;
    template <class U> RawAllocator(const RawAllocator<U>&) noexcept {}
    template <class U> void construct(U*) noexcept {}
    template <class U, class... A> void construct(U* p, A&&... a) { ::new (static_cast<void*>(p)) U(std::forward<A>(a)...); }
};

template <class T>
using RawVector = std::vector<T, RawAllocator<T>>;

}
