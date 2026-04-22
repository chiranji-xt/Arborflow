#pragma once
#include <cstdint>
#include <unordered_map>
#include <memory>
#include "bit_vector.hpp"

/*
 * veb_tree.hpp — ArborFlow Gatekeeper Layer 2
 * ---------------------------------------------
 * Two-tier RS-vEB (Real-Space Van Emde Boas) Tree for 32-bit IPv4 space.
 *
 * Standard vEB over u=2^32 is impractical (gigabytes of pointer arrays).
 * This implementation splits each IP into two 16-bit halves:
 *
 *   top  = ip >> 16        → key into an unordered_map (cluster selector)
 *   bot  = ip & 0xFFFF     → index into a 64KB BitVector (cluster content)
 *
 * Memory is allocated per-cluster on demand. An empty cluster costs nothing.
 * A populated cluster costs one 8KB BitVector (2^16 bits / 8).
 *
 * Complexity:
 *   member / insert / delete — O(1) amortised (hash lookup + bit op)
 *   Worst-case space          — O(n) where n = distinct top-16 prefixes
 *
 * C++ improvements over C version:
 *   - std::unordered_map replaces hand-rolled hash map with chaining
 *   - std::unique_ptr manages cluster lifetimes automatically (RAII)
 *   - No raw malloc/free anywhere
 *   - Clean copy/move semantics
 */

namespace ArborFlow {

class VebTree {
public:
    VebTree();
    ~VebTree() = default;

    // Non-copyable (unique_ptr clusters), movable
    VebTree(const VebTree&)            = delete;
    VebTree& operator=(const VebTree&) = delete;
    VebTree(VebTree&&)                 = default;
    VebTree& operator=(VebTree&&)      = default;

    /*
     * insert(ip)  — Insert a 32-bit IP into the tree.
     * remove(ip)  — Remove a 32-bit IP from the tree.
     * member(ip)  — Returns true if `ip` is in the tree. O(1) amortised.
     * empty()     — True if no IPs are stored.
     * count()     — Number of IPs currently stored.
     */
    void     insert(uint32_t ip);
    void     remove(uint32_t ip);
    bool     member(uint32_t ip) const;
    bool     empty()  const noexcept { return count_ == 0; }
    uint32_t count()  const noexcept { return count_; }

    int32_t  minIP()  const noexcept { return min_; }
    int32_t  maxIP()  const noexcept { return max_; }

private:
    // top-16 bits → BitVector for bottom-16 bits
    std::unordered_map<uint16_t, std::unique_ptr<BitVector>> clusters_;
    int32_t  min_   = -1;
    int32_t  max_   = -1;
    uint32_t count_ = 0;

    BitVector* getCluster(uint16_t top) const;
    BitVector* getOrCreateCluster(uint16_t top);
};

} // namespace ArborFlow
