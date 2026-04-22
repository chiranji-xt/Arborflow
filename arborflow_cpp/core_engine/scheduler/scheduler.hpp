#pragma once
#include <array>
#include <cstddef>
#include <optional>
#include "../scheduler/packet.hpp"

/*
 * scheduler.hpp — ArborFlow Priority Scheduler (Max Heap)
 * ---------------------------------------------------------
 * Processes packets in priority order so critical traffic
 * (DNS, HTTP/HTTPS) is always handled first.
 *
 * Priority scale (1–10):
 *   DNS (UDP:53)          → 9  (highest)
 *   HTTP/HTTPS (TCP:80/443)→ 8
 *   All other traffic     → 5  (normal)
 *
 * Data structure: Array-based Max Heap
 *   insert  → O(log n) via heapify_up
 *   extract → O(log n) via heapify_down
 *   peek    → O(1)
 *
 * C++ improvements over C version:
 *   - std::array replaces raw C array — bounds-safe
 *   - std::optional<Packet> for peek — no raw pointer returned
 *   - RAII constructor; no scheduler_init() call needed
 *   - Proper encapsulation of swap/heapify helpers
 */

namespace ArborFlow {

class Scheduler {
public:
    static constexpr std::size_t MAX_CAPACITY = 10'000;

    Scheduler() = default;
    ~Scheduler() = default;

    /*
     * insert(p)  — Add packet to heap. Returns false if at capacity.
     * extract(p) — Remove and return highest-priority packet.
     *              Returns false if empty.
     * peek()     — Return highest-priority packet without removing it.
     *              Returns std::nullopt if empty.
     * empty()    — True if no packets in heap.
     * size()     — Number of packets currently in heap.
     */
    bool                  insert(const Packet& p);
    bool                  extract(Packet& p);
    std::optional<Packet> peek() const;
    bool                  empty() const noexcept { return size_ == 0; }
    std::size_t           size()  const noexcept { return size_; }

private:
    std::array<Packet, MAX_CAPACITY> heap_{};
    std::size_t                      size_ = 0;

    void heapifyUp(std::size_t index);
    void heapifyDown(std::size_t index);
    void swap(std::size_t a, std::size_t b);
};

} // namespace ArborFlow
