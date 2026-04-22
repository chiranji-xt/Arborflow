#pragma once
#include <cstdint>
#include <string>
#include "bit_vector.hpp"
#include "veb_tree.hpp"

/*
 * gatekeeper.hpp — ArborFlow Filtering Gatekeeper
 * -------------------------------------------------
 * Two-layer IP filtering pipeline:
 *
 *   Layer 1 — BitVector  (O(1))           — static global blacklist (prefix check)
 *   Layer 2 — RS-vEB Tree (O(1) amortised) — dynamic suspicious watchlist (exact match)
 *
 * Decision per packet:
 *   DROP (true)  → IP is on blacklist or watchlist
 *   PASS (false) → IP is clean, forward to scheduler
 *
 * C++ improvements over C version:
 *   - RAII: BitVector and VebTree are value members — no gk_init/gk_destroy needed
 *   - No manual memset or NULL checks
 *   - loadBlacklist returns a structured result
 *   - printStats is const-correct
 */

namespace ArborFlow {

class Gatekeeper {
public:
    static constexpr uint32_t MAX_BLACKLIST_IPS = 1u << 20; // 1,048,576

    // Constructor initialises both layers automatically (RAII)
    Gatekeeper();
    ~Gatekeeper() = default;

    // Non-copyable (VebTree is non-copyable), movable
    Gatekeeper(const Gatekeeper&)            = delete;
    Gatekeeper& operator=(const Gatekeeper&) = delete;
    Gatekeeper(Gatekeeper&&)                 = default;
    Gatekeeper& operator=(Gatekeeper&&)      = default;

    /*
     * loadBlacklist — Read newline-separated IPv4 addresses from `filepath`
     *                 and insert into Layer 1 (BitVector prefix) + Layer 2 (vEB exact).
     *                 Supports dotted-decimal ("192.168.1.1") and hex ("0xC0A80101").
     *                 Lines starting with '#' are comments and skipped.
     *                 Returns number of IPs loaded, -1 on error.
     */
    int loadBlacklist(const std::string& filepath);

    /*
     * watchlistAdd    — Dynamically add a suspicious IP to Layer 2.
     *                   Called by the Python ML bridge when anomalies are detected.
     * watchlistRemove — Remove an IP from the watchlist (e.g. after timeout).
     */
    void watchlistAdd(uint32_t ip);
    void watchlistRemove(uint32_t ip);

    /*
     * checkIP — Core per-packet decision function.
     *
     *   Returns: true  → DROP the packet (malicious)
     *            false → PASS the packet (clean)
     *
     *   Pipeline:
     *     1. Layer 1 (BitVector):  if /16 prefix blacklisted → do exact lookup
     *     2. Layer 2 (vEB Tree):   confirm 32-bit exact match → DROP
     *     3. Dynamic watchlist:    ML-added IPs → DROP
     *     4. Otherwise             → PASS
     */
    bool checkIP(uint32_t ip);

    // Stats accessors
    uint32_t blacklistCount() const noexcept { return blacklistCount_; }
    uint32_t watchlistCount() const noexcept { return watchlist_.count(); }
    uint32_t dropCount()      const noexcept { return dropCount_; }
    uint32_t passCount()      const noexcept { return passCount_; }

    void printStats() const;

private:
    BitVector blacklist_;       // Layer 1: top-16-bit prefix fast check (8 KB)
    VebTree   watchlist_;       // Layer 2: exact 32-bit IP match (dynamic)
    uint32_t  blacklistCount_ = 0;
    uint32_t  dropCount_      = 0;
    uint32_t  passCount_      = 0;
};

} // namespace ArborFlow
