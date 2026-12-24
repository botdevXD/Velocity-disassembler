#pragma once
#include "analysis/Cfg.h"
#include "core/Prefetch.h"
#include "core/ThreadPool.h"
#include <algorithm>
#include <atomic>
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

    void ahead(size_t i) const {
        if (i + 16 < order_.size()) prefetch(order_[i + 16]), prefetch(reinterpret_cast<const char*>(order_[i + 16]) + 64);
        if (i + 8 < order_.size()) prefetch(order_[i + 8]->second.callees.data());
    }

    size_t         count(VA va) const { return indexOf(va) != kNone; }
    iterator       find(VA va) { const size_t i = indexOf(va); return i == kNone ? end() : begin() + i; }
    const_iterator find(VA va) const { const size_t i = indexOf(va); return i == kNone ? end() : begin() + i; }
    iterator       lower_bound(VA va) { return begin() + firstFrom(va); }
    const_iterator lower_bound(VA va) const { return begin() + firstFrom(va); }
    iterator       upper_bound(VA va) { return begin() + firstFrom(va + 1); }
    const_iterator upper_bound(VA va) const { return begin() + firstFrom(va + 1); }

    Entry* grow(size_t n) {
        slabs_.push_back(std::make_unique<Slab>(n));
        return slabs_.back()->at;
    }
    static Function& make(Entry* at, VA va) {
        Entry* const e = ::new (static_cast<void*>(at)) Entry();
        e->first = e->second.entry = va;
        return e->second;
    }
    void made() { slabs_.back()->n = slabs_.back()->room; }

    void settle(ThreadPool& pool) {
        constexpr size_t kStep = 4096;
        std::vector<std::pair<Entry*, Entry*>> parts;
        for (const auto& s : slabs_)
            for (size_t i = 0; i < s->n; i += kStep) parts.push_back({s->at + i, s->at + std::min(s->n, i + kStep)});
        const auto each = [&](auto&& f) {
            pool.parallelWork(0, parts.size(), 1, [&](size_t i, unsigned) {
                for (Entry* e = parts[i].first; e != parts[i].second; ++e) if (e->second.end) f(e, i);
            });
        };
        std::vector<std::pair<VA, VA>> ends(parts.size(), {~VA(0), 0});
        each([&](Entry* e, size_t i) { ends[i] = {std::min(ends[i].first, e->first), std::max(ends[i].second, e->first + 1)}; });
        low_ = ~VA(0);
        high_ = 0;
        for (const auto& [low, high] : ends) { low_ = std::min(low_, low); high_ = std::max(high_, high); }
        order_.clear();
        if (!high_) { cells_.clear(); low_ = 0; return; }
        cells_.resize(((high_ - low_) >> 6) + 1);
        const size_t step = 1 << 16, runs = (cells_.size() + step - 1) / step;
        const auto run = [&](size_t i, auto&& f) { for (size_t k = i * step; k < std::min(cells_.size(), (i + 1) * step); ++k) f(cells_[k]); };
        pool.parallelWork(0, runs, 1, [&](size_t i, unsigned) { run(i, [](Cell& c) { c = {}; }); });
        each([&](Entry* e, size_t) { std::atomic_ref<u64>(cells_[(e->first - low_) >> 6].starts).fetch_or(1ull << ((e->first - low_) & 63), std::memory_order_relaxed); });
        std::vector<u32> count(runs + 1, 0);
        pool.parallelWork(0, runs, 1, [&](size_t i, unsigned) { u32 n = 0; run(i, [&](const Cell& c) { n += static_cast<u32>(std::popcount(c.starts)); }); count[i + 1] = n; });
        for (size_t i = 0; i < runs; ++i) count[i + 1] += count[i];
        pool.parallelWork(0, runs, 1, [&](size_t i, unsigned) { run(i, [n = count[i]](Cell& c) mutable { c.before = n; n += static_cast<u32>(std::popcount(c.starts)); }); });
        order_.resize(count[runs]);
        std::atomic<size_t> all{0};
        for (const auto& s : slabs_)
            pool.parallelWork(0, (s->n + kStep - 1) / kStep, 1, [&, at = s->at, n = s->n](size_t part, unsigned) {
                size_t live = 0;
                for (size_t i = part * kStep; i < std::min(n, (part + 1) * kStep); ++i) if (at[i].second.end) { order_[indexOf(at[i].first)] = at + i; ++live; }
                all.fetch_add(live, std::memory_order_relaxed);
            });
        replaced_ = all > order_.size();
    }
    bool replaced() const { return replaced_; }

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
    bool replaced_ = false;
    std::vector<Entry*> order_;
    std::vector<Cell>   cells_;
    VA low_ = 0, high_ = 0;
};

}
