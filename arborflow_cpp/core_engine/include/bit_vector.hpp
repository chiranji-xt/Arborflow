#pragma once
#include <cstdint>
#include <vector>
#include <stdexcept>

/*
 * bit_vector.hpp — ArborFlow Gatekeeper Layer 1
 * -----------------------------------------------
 * A memory-efficient boolean array using bitwise operations.
 * Each IP prefix is mapped to a single bit, giving O(1) lookup/insert/delete.
 *
 * Memory cost for 2^16 entries (bottom-tier cluster): 8 KB
 *
 * C++ improvements over C version:
 *   - RAII: memory managed automatically via std::vector
 *   - No raw malloc/free; no NULL pointer checks needed
 *   - Bounds checking available in debug builds
 *   - Copy/move semantics handled by compiler
 */

namespace ArborFlow {

class BitVector {
public:
    static constexpr uint32_t WORD_SIZE  = 64;
    static constexpr uint32_t WORD_SHIFT = 6;        // log2(64)
    static constexpr uint32_t WORD_MASK  = 0x3F;     // 63

    /*
     * Construct a BitVector with `capacity` bits, all initialised to 0.
     * Throws std::invalid_argument if capacity == 0.
     */
    explicit BitVector(uint32_t capacity);

    // RAII — std::vector handles deallocation automatically
    ~BitVector() = default;

    // Allow copy and move (vector handles it)
    BitVector(const BitVector&)            = default;
    BitVector& operator=(const BitVector&) = default;
    BitVector(BitVector&&)                 = default;
    BitVector& operator=(BitVector&&)      = default;

    /*
     * set(index)      — Mark bit `index` as 1 (IP is blacklisted).
     * clear(index)    — Mark bit `index` as 0 (remove from blacklist).
     * contains(index) — Returns true if bit `index` is set. O(1).
     * reset()         — Set all bits to 0 (clear the entire list).
     * empty()         — True if no bits are set.
     */
    void set(uint32_t index);
    void clear(uint32_t index);
    bool contains(uint32_t index) const;
    void reset();
    bool empty() const;

    uint32_t capacity()  const noexcept { return capacity_; }
    uint32_t numWords()  const noexcept { return static_cast<uint32_t>(words_.size()); }

private:
    std::vector<uint64_t> words_;
    uint32_t              capacity_;

    void checkBounds(uint32_t index) const;
};

} // namespace ArborFlow
