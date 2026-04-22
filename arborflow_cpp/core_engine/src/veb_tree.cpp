#include "../include/veb_tree.hpp"

/*
 * veb_tree.cpp — ArborFlow Gatekeeper Layer 2
 * ---------------------------------------------
 * Two-tier RS-vEB implementation.
 *
 * Each 32-bit IP is split:
 *   top (uint16_t) = ip >> 16
 *   bot (uint16_t) = ip & 0xFFFF
 *
 * Lookups: clusters_[top] -> BitVector, then bv.contains(bot).
 * Inserts: create cluster BitVector on first use, then bv.set(bot).
 *
 * std::unordered_map replaces the hand-rolled FNV-1a hash map from C.
 * std::unique_ptr<BitVector> ensures clusters are freed when erased.
 */

namespace ArborFlow {

VebTree::VebTree() {
    clusters_.reserve(1024); // reserve space to match C version's bucket count
}

BitVector* VebTree::getCluster(uint16_t top) const {
    auto it = clusters_.find(top);
    if (it == clusters_.end()) return nullptr;
    return it->second.get();
}

BitVector* VebTree::getOrCreateCluster(uint16_t top) {
    auto it = clusters_.find(top);
    if (it != clusters_.end()) return it->second.get();

    // Create new 64KB BitVector for bottom 16 bits
    auto bv = std::make_unique<BitVector>(1u << 16);
    BitVector* raw = bv.get();
    clusters_.emplace(top, std::move(bv));
    return raw;
}

void VebTree::insert(uint32_t ip) {
    uint16_t top = static_cast<uint16_t>(ip >> 16);
    uint16_t bot = static_cast<uint16_t>(ip & 0xFFFF);

    BitVector* cluster = getOrCreateCluster(top);
    if (!cluster) return;

    if (!cluster->contains(bot)) {
        cluster->set(bot);
        count_++;

        if (min_ == -1 || static_cast<int32_t>(ip) < min_) min_ = static_cast<int32_t>(ip);
        if (max_ == -1 || static_cast<int32_t>(ip) > max_) max_ = static_cast<int32_t>(ip);
    }
}

void VebTree::remove(uint32_t ip) {
    uint16_t top = static_cast<uint16_t>(ip >> 16);
    uint16_t bot = static_cast<uint16_t>(ip & 0xFFFF);

    BitVector* cluster = getCluster(top);
    if (!cluster || !cluster->contains(bot)) return;

    cluster->clear(bot);
    count_--;

    // Lazy cleanup: free empty cluster
    if (cluster->empty()) {
        clusters_.erase(top);
    }

    if (count_ == 0) {
        min_ = -1;
        max_ = -1;
    }
}

bool VebTree::member(uint32_t ip) const {
    if (count_ == 0) return false;

    uint16_t top = static_cast<uint16_t>(ip >> 16);
    uint16_t bot = static_cast<uint16_t>(ip & 0xFFFF);

    BitVector* cluster = getCluster(top);
    if (!cluster) return false;

    return cluster->contains(bot);
}

} // namespace ArborFlow
