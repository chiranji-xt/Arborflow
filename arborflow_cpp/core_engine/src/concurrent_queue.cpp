#include "../include/concurrent_queue.hpp"

/*
 * concurrent_queue.cpp — Lock-Free SPSC Queue Implementation
 * -----------------------------------------------------------
 * Uses std::atomic<uint32_t> for head and tail — same semantics
 * as C11 atomic_uint but with cleaner C++ syntax.
 *
 * Why atomics work here:
 *   A normal int operation like `tail = tail + 1` is actually 3 steps:
 *     1. Read value of tail
 *     2. Add 1
 *     3. Write back
 *   Two threads doing this simultaneously can both read the same value
 *   and both write the same result — losing an increment.
 *   With atomics, the operation is indivisible (one thread completes
 *   before the other can read), ensuring correctness without mutexes.
 */

namespace ArborFlow {

ConcurrentQueue::ConcurrentQueue() : head_(0), tail_(0) {
    // buffer_ is zero-initialised by std::array default constructor
}

bool ConcurrentQueue::enqueue(const Packet& p) {
    uint32_t tail      = tail_.load(std::memory_order_relaxed);
    uint32_t next_tail = (tail + 1) % CAPACITY;

    // Queue full?
    if (next_tail == head_.load(std::memory_order_acquire))
        return false;

    buffer_[tail] = p;
    tail_.store(next_tail, std::memory_order_release);
    return true;
}

bool ConcurrentQueue::dequeue(Packet& p) {
    uint32_t head = head_.load(std::memory_order_relaxed);

    // Queue empty?
    if (head == tail_.load(std::memory_order_acquire))
        return false;

    p = buffer_[head];
    head_.store((head + 1) % CAPACITY, std::memory_order_release);
    return true;
}

bool ConcurrentQueue::empty() const noexcept {
    return head_.load(std::memory_order_relaxed) ==
           tail_.load(std::memory_order_relaxed);
}

bool ConcurrentQueue::full() const noexcept {
    uint32_t tail      = tail_.load(std::memory_order_relaxed);
    uint32_t next_tail = (tail + 1) % CAPACITY;
    return next_tail == head_.load(std::memory_order_relaxed);
}

} // namespace ArborFlow
