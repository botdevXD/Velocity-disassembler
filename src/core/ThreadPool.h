#pragma once
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <queue>
#include <thread>
#include <type_traits>
#include <vector>

namespace velocity_dism {

class ThreadPool {
public:
    explicit ThreadPool(unsigned threads = 0) {
        if (threads == 0) {
            threads = std::thread::hardware_concurrency();
            if (threads == 0) threads = 4;
            threads = threads / 2;
            if (threads < 2) threads = 2;
        }
        workers_.reserve(threads);
        try {
            for (unsigned i = 0; i < threads; ++i) workers_.emplace_back([this] { workerLoop(); });
        } catch (const std::exception&) {
            if (workers_.empty()) throw;
        }
        threads_ = static_cast<unsigned>(workers_.size());
    }

    ~ThreadPool() {
        {
            std::unique_lock<std::mutex> lk(mtx_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_)
            if (t.joinable()) t.join();
    }

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    unsigned size() const { return threads_; }

    template <class F, class... Args>
    auto submit(F&& f, Args&&... args)
        -> std::future<std::invoke_result_t<F, Args...>> {
        using Ret = std::invoke_result_t<F, Args...>;
        auto task = std::make_shared<std::packaged_task<Ret()>>(
            std::bind(std::forward<F>(f), std::forward<Args>(args)...));
        std::future<Ret> fut = task->get_future();
        {
            std::unique_lock<std::mutex> lk(mtx_);
            jobs_.emplace([task] { (*task)(); });
        }
        cv_.notify_one();
        return fut;
    }

    template <class Body>
    void parallelFor(std::size_t begin, std::size_t end, Body&& body) {
        parallelWork(begin, end, 0, [&](std::size_t i, unsigned) { body(i); });
    }

    template <class Body>
    void parallelWork(std::size_t begin, std::size_t end, std::size_t step, Body&& body) {
        if (end <= begin) return;
        struct State {
            std::atomic<std::size_t> next, remaining;
            std::atomic<bool>        failed{false};
            std::mutex               mtx;
            std::condition_variable  done;
            std::exception_ptr       error;
        };
        auto st = std::make_shared<State>();
        st->next = begin;
        st->remaining = end - begin;

        const std::size_t grain = step ? step : std::max<std::size_t>(1, (end - begin) / (threads_ * 8));
        auto* fn = &body;

        auto chunkWorker = [st, fn, end, grain](unsigned worker) {
            for (;;) {
                const std::size_t start = st->next.fetch_add(grain);
                if (start >= end) break;
                const std::size_t stop = std::min(start + grain, end);
                try {
                    if (!st->failed) for (std::size_t i = start; i < stop; ++i) (*fn)(i, worker);
                } catch (...) {
                    std::lock_guard<std::mutex> lk(st->mtx);
                    if (!st->error) st->error = std::current_exception();
                    st->failed = true;
                }
                if (st->remaining.fetch_sub(stop - start) == stop - start) {
                    std::lock_guard<std::mutex> lk(st->mtx);
                    st->done.notify_one();
                }
            }
        };
        const std::size_t tasks = std::min<std::size_t>(threads_, (end - begin + grain - 1) / grain);
        unsigned started = 0;
        try {
            for (; started < tasks; ++started) submit(chunkWorker, started);
        } catch (const std::exception&) {}
        if (!started) chunkWorker(0);

        std::unique_lock<std::mutex> lk(st->mtx);
        st->done.wait(lk, [&] { return st->remaining.load() == 0; });
        if (st->error) std::rethrow_exception(st->error);
    }

private:
    void workerLoop() {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock<std::mutex> lk(mtx_);
                cv_.wait(lk, [this] { return stop_ || !jobs_.empty(); });
                if (stop_ && jobs_.empty()) return;
                job = std::move(jobs_.front());
                jobs_.pop();
            }
            job();
        }
    }

    std::vector<std::thread>          workers_;
    std::queue<std::function<void()>> jobs_;
    std::mutex                        mtx_;
    std::condition_variable           cv_;
    bool                              stop_ = false;
    unsigned                          threads_ = 0;
};

template <class T>
class Later {
public:
    template <class F> Later(ThreadPool& pool, F&& make) : result_(pool.submit(std::forward<F>(make))) {}
    ~Later() { if (result_.valid()) result_.wait(); }
    Later(const Later&) = delete;
    Later& operator=(const Later&) = delete;
    T get() { return result_.get(); }

private:
    std::future<T> result_;
};

}
