#pragma once
#include <cstdlib>
#include <new>
#include <type_traits>
#include <utility>

namespace velocity_dism {

template <class T>
class ZeroVector {
    static_assert(std::is_trivially_copyable_v<T>);

public:
    ZeroVector() = default;
    ZeroVector(ZeroVector&& o) noexcept : data_(std::exchange(o.data_, nullptr)), size_(std::exchange(o.size_, 0)) {}
    ZeroVector& operator=(ZeroVector&& o) noexcept {
        std::swap(data_, o.data_);
        std::swap(size_, o.size_);
        return *this;
    }
    ~ZeroVector() { std::free(data_); }

    void reset(size_t n) {
        std::free(std::exchange(data_, nullptr));
        size_ = 0;
        if (!n) return;
        data_ = static_cast<T*>(std::calloc(n, sizeof(T)));
        if (!data_) throw std::bad_alloc();
        size_ = n;
    }

    size_t size() const { return size_; }
    bool   empty() const { return !size_; }
    T*       data() { return data_; }
    const T* data() const { return data_; }
    T&       operator[](size_t i) { return data_[i]; }
    const T& operator[](size_t i) const { return data_[i]; }
    const T* begin() const { return data_; }
    const T* end() const { return data_ + size_; }

private:
    T*     data_ = nullptr;
    size_t size_ = 0;
};

}
