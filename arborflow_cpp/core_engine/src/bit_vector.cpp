#include "../include/bit_vector.hpp"
#include <cstring>
#include <stdexcept>

/*
 * bit_vector.cpp — ArborFlow Gatekeeper Layer 1
 * -----------------------------------------------
 * Bitwise word operations:
 *   word index  = index >> 6      (divide by 64)
 *   bit  offset = index &  0x3F   (modulo 64)
 *   mask        = 1ULL << offset
 */

namespace ArborFlow {

BitVector::BitVector(uint32_t capacity) : capacity_(capacity) {
    if (capacity == 0)
        throw std::invalid_argument("[BitVector] capacity must be > 0");

    uint32_t num_words = (capacity + WORD_SIZE - 1) / WORD_SIZE;
    words_.assign(num_words, 0ULL);
}

void BitVector::checkBounds(uint32_t index) const {
    if (index >= capacity_)
        throw std::out_of_range("[BitVector] index out of range");
}

void BitVector::set(uint32_t index) {
    checkBounds(index);
    words_[index >> WORD_SHIFT] |= (1ULL << (index & WORD_MASK));
}

void BitVector::clear(uint32_t index) {
    checkBounds(index);
    words_[index >> WORD_SHIFT] &= ~(1ULL << (index & WORD_MASK));
}

bool BitVector::contains(uint32_t index) const {
    checkBounds(index);
    return (words_[index >> WORD_SHIFT] >> (index & WORD_MASK)) & 1ULL;
}

void BitVector::reset() {
    std::fill(words_.begin(), words_.end(), 0ULL);
}

bool BitVector::empty() const {
    for (auto w : words_)
        if (w != 0ULL) return false;
    return true;
}

} // namespace ArborFlow
