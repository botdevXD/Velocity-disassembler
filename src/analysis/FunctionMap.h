#pragma once
#include "analysis/Cfg.h"
#include "core/ThreadPool.h"
#include <bit>
#include <compare>
#include <iterator>
#include <memory>
#include <new>
#include <type_traits>
#include <vector>

namespace velocity_dism::analysis {

class FunctionMap {
public:
    struct Entry {
        VA       first = 0;
        Function second;
    };

    template <bool Const>
    class Iterator {
    public:
        using iterator_category = std::random_access_iterator_tag;
        using value_type        = Entry;
        using difference_type   = std::ptrdiff_t;
        using reference         = std::conditional_t<Const, const Entry&, Entry&>;
        using pointer           = std::conditional_t<Const, const Entry*, Entry*>;

        Iterator() = default;
        explicit Iterator(Entry* const* at) : at_(at) {}
        operator Iterator<true>() const { return Iterator<true>(at_); }

        reference operator*() const { return **at_; }
        pointer   operator->() const { return *at_; }
        reference operator[](difference_type n) const { return *at_[n]; }
        Iterator& operator++() { ++at_; return *this; }
        Iterator& operator--() { --at_; return *this; }
        Iterator  operator++(int) { Iterator was = *this; ++at_; return was; }
        Iterator  operator--(int) { Iterator was = *this; --at_; return was; }
        Iterator& operator+=(difference_type n) { at_ += n; return *this; }
        Iterator& operator-=(difference_type n) { at_ -= n; return *this; }
        friend Iterator operator+(Iterator i, difference_type n) { return i += n; }
        friend Iterator operator+(difference_type n, Iterator i) { return i += n; }
        friend Iterator operator-(Iterator i, difference_type n) { return i -= n; }
        friend difference_type operator-(Iterator a, Iterator b) { return a.at_ - b.at_; }
        friend bool operator==(Iterator a, Iterator b) { return a.at_ == b.at_; }
        friend auto operator<=>(Iterator a, Iterator b) { return a.at_ <=> b.at_; }

    private:
        Entry* const* at_ = nullptr;
    };
    using iterator       = Iterator<false>;
    using const_iterator = Iterator<true>;

    static constexpr size_t kNone = ~size_t(0);

    size_t size() const { return order_.size(); }
    bool   empty() const { return order_.empty(); }
    iterator       begin() { return iterator(order_.data()); }
    iterator       end() { return iterator(order_.data() + order_.size()); }
    const_iterator begin() const { return const_iterator(order_.data()); }
    const_iterator end() const { return const_iterator(order_.data() + order_.size()); }

    size_t indexOf(VA va) const {
        if (va < low_ || va >= high_) return kNone;
        const Cell& c = cells_[(va - low_) >> 6];
        const u64 bit = 1ull << ((va - low_) & 63);
        return c.starts & bit ? c.before + std::popcount(c.starts & (bit - 1)) : kNone;
    }
    size_t firstFrom(VA va) const {
        if (va <= low_) return 0;
        if (va >= high_) return order_.size();
        const Cell& c = cells_[(va - low_) >> 6];
        return c.before + std::popcount(c.starts & ((1ull << ((va - low_) & 63)) - 1));
    }
    Function&       at(size_t i) { return order_[i]->second; }
    const Function& at(size_t i) const { return order_[i]->second; }

    size_t         count(VA va) const { return indexOf(va) != kNone; }
    iterator       find(VA va) { const size_t i = indexOf(va); return i == kNone ? end() : begin() + i; }
    const_iterator find(VA va) const { const size_t i = indexOf(va); return i == kNone ? end() : begin() + i; }
    iterator       lower_bound(VA va) { return begin() + firstFrom(va); }
    const_iterator lower_bound(VA va) const { return begin() + firstFrom(va); }
    iterator       upper_bound(VA va) { return begin() + firstFrom(va + 1); }
    const_iterator upper_bound(VA va) const { return begin() + firstFrom(va + 1); }

    Entry* grow(size_t n, ThreadPool& pool) {
        slabs_.push_back(std::make_unique<Slab>(n));
        Entry* at = slabs_.back()->at;
        pool.parallelFor(0, n, [&](size_t i) { ::new (static_cast<void*>(at + i)) Entry(); });
        slabs_.back()->n = n;
        return at;
    }

    void settle() {
        low_ = ~VA(0);
        high_ = 0;
        const auto each = [&](auto&& f) {
            for (const auto& s : slabs_)
                for (size_t i = 0; i < s->n; ++i) if (!s->at[i].second.insns.empty()) f(s->at + i);
        };
        each([&](Entry* e) { low_ = std::min(low_, e->first); high_ = std::max(high_, e->first + 1); });
        order_.clear();
        cells_.clear();
        if (!high_) { low_ = 0; return; }
        cells_.resize(((high_ - low_) >> 6) + 1);
        each([&](Entry* e) { cells_[(e->first - low_) >> 6].starts |= 1ull << ((e->first - low_) & 63); });
        u32 n = 0;
        for (Cell& c : cells_) { c.before = n; n += std::popcount(c.starts); }
        order_.resize(n);
        each([&](Entry* e) { order_[indexOf(e->first)] = e; });
    }

    void shift(i64 delta) {
        for (Entry* e : order_) e->first += delta;
        low_ += delta;
        high_ += delta;
    }

private:
    struct Slab {
        explicit Slab(size_t count) : at(std::allocator<Entry>().allocate(count)), room(count) {}
        ~Slab() { std::destroy_n(at, n); std::allocator<Entry>().deallocate(at, room); }
        Slab(const Slab&) = delete;
        Slab& operator=(const Slab&) = delete;
        Entry* at;
        size_t n = 0, room;
    };
    struct Cell { u64 starts = 0; u32 before = 0; };

    std::vector<std::unique_ptr<Slab>> slabs_;
    std::vector<Entry*> order_;
    std::vector<Cell>   cells_;
    VA low_ = 0, high_ = 0;
};

}
