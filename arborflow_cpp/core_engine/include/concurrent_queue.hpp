#pragma once
#include <atomic>
#include <array>
#include <cstddef>
#include "packet.hpp"

/*
 * concurrent_queue.hpp — ArborFlow Lock-Free SPSC Queue
 * -------------------------------------------------------
 * Thread-safe queue for passing packets from the capture thread
 * to the processing thread, using atomic operations (no mutexes).
 *
 * Design: Single-Producer Single-Consumer (SPSC) circular buffer.
 *
 * Why lock-free?
 *   Mutexes cause OS context switches → thousands of nanoseconds.
 *   Atomic CPU instructions          → 10–100 nanoseconds.
 *   Zero contention between threads.
 *
 * C++ improvements over C version:
 *   - std::atomic<uint32_t> replaces C11 atomic_uint — cleaner syntax
 *   - std::array replaces raw C array — bounds-safe, no manual sizing
 *   - RAII constructor initialises atomics properly
 *   - Template-ready design (fixed to Packet here for clarity)
 */

namespace ArborFlow {

class ConcurrentQueue {
public:
    static constexpr std::size_t CAPACITY = 1024; // Must be power of 2

    ConcurrentQueue();
    ~ConcurrentQueue() = default;

    // Non-copyable, non-movable (atomics aren't copyable)
    ConcurrentQueue(const ConcurrentQueue&)            = delete;
    ConcurrentQueue& operator=(const ConcurrentQueue&) = delete;

    /*
     * enqueue(p) — Add packet to queue (producer side).
     *              Returns true if successful, false if queue full.
     * dequeue(p) — Remove packet from queue (consumer side).
     *              Returns true if successful, false if queue empty.
     * empty()    — True if queue has no items.
     * full()     — True if queue is at capacity.
     */
    bool enqueue(const Packet& p);
    bool dequeue(Packet& p);
    bool empty() const noexcept;
    bool full()  const noexcept;

private:
    std::array<Packet, CAPACITY> buffer_;
    std::atomic<uint32_t>        head_;  // Consumer reads here
    std::atomic<uint32_t>        tail_;  // Producer writes here
};

} // namespace ArborFlow
