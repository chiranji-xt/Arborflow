#include "../include/gatekeeper.hpp"
#include <cstdio>
#include <cstring>
#include <string>

/*
 * gatekeeper.cpp — ArborFlow Filtering Gatekeeper
 * -------------------------------------------------
 * Two-layer IP filtering engine:
 *   Layer 1 — BitVector  (static blacklist,  O(1))
 *   Layer 2 — RS-vEB Tree (dynamic watchlist, O(1) amortised)
 *
 * The BitVector holds the TOP 16 BITS of each blacklisted IP.
 * This gives a fast /16 prefix check — if the prefix is not flagged,
 * we skip the vEB lookup entirely. If it IS flagged, we do an exact
 * 32-bit lookup in the vEB to avoid false positives.
 */

namespace ArborFlow {

// Blacklist BitVector covers 2^16 top-prefix entries (8 KB)
Gatekeeper::Gatekeeper() : blacklist_(1u << 16) {
    std::printf("[Gatekeeper] Initialised. Layer 1 (BitVector) + Layer 2 (RS-vEB) ready.\n");
}

int Gatekeeper::loadBlacklist(const std::string& filepath) {
    FILE* f = std::fopen(filepath.c_str(), "r");
    if (!f) {
        std::fprintf(stderr, "[Gatekeeper] Cannot open blacklist file: %s\n", filepath.c_str());
        return -1;
    }

    char    line[64];
    int     loaded = 0;

    while (std::fgets(line, sizeof(line), f)) {
        // Strip trailing newline
        size_t len = std::strlen(line);
        if (len > 0 && line[len - 1] == '\n') line[len - 1] = '\0';

        // Skip comments and blank lines
        if (line[0] == '#' || line[0] == '\0') continue;

        uint32_t ip = 0;

        if ((line[0] == '0') && (line[1] == 'x' || line[1] == 'X')) {
            // Hex format: 0xC0A80101
            ip = static_cast<uint32_t>(std::strtoul(line, nullptr, 16));
        } else {
            // Dotted-decimal: "192.168.1.1"
            unsigned int a, b, c, d;
            if (std::sscanf(line, "%u.%u.%u.%u", &a, &b, &c, &d) != 4 ||
                a > 255 || b > 255 || c > 255 || d > 255) {
                std::fprintf(stderr, "[Gatekeeper] Skipping invalid IP: %s\n", line);
                continue;
            }
            ip = (a << 24) | (b << 16) | (c << 8) | d;
        }

        // Layer 1: store top-16 prefix for fast first gate
        uint16_t top = static_cast<uint16_t>(ip >> 16);
        blacklist_.set(top);

        // Layer 2: exact 32-bit entry in vEB
        watchlist_.insert(ip);

        loaded++;
        blacklistCount_++;

        if (loaded >= static_cast<int>(MAX_BLACKLIST_IPS)) {
            std::fprintf(stderr, "[Gatekeeper] Blacklist cap (%u) reached.\n", MAX_BLACKLIST_IPS);
            break;
        }
    }

    std::fclose(f);
    std::printf("[Gatekeeper] Loaded %d IPs from %s\n", loaded, filepath.c_str());
    return loaded;
}

void Gatekeeper::watchlistAdd(uint32_t ip) {
    watchlist_.insert(ip);
}

void Gatekeeper::watchlistRemove(uint32_t ip) {
    watchlist_.remove(ip);
}

bool Gatekeeper::checkIP(uint32_t ip) {
    uint16_t top = static_cast<uint16_t>(ip >> 16);

    // --- LAYER 1: BitVector prefix check O(1) ---
    if (blacklist_.contains(top)) {
        // /16 prefix is flagged — do exact lookup to avoid false positives
        if (watchlist_.member(ip)) {
            dropCount_++;
            return true; // DROP: confirmed blacklisted
        }
        // Prefix matched but exact IP not in tree — could be same /16 subnet
        // Fall through: treat as clean unless watchlist also catches it below
    }

    // --- LAYER 2: Dynamic watchlist (ML-added IPs) ---
    // Catches real-time threat additions after initial blacklist load
    if (watchlist_.member(ip)) {
        dropCount_++;
        return true; // DROP: on dynamic watchlist
    }

    passCount_++;
    return false; // PASS
}

void Gatekeeper::printStats() const {
    std::printf("[Gatekeeper Stats]\n");
    std::printf("  Blacklist IPs loaded : %u\n", blacklistCount_);
    std::printf("  Watchlist IPs active : %u\n", watchlist_.count());
    std::printf("  Packets dropped      : %u\n", dropCount_);
    std::printf("  Packets passed       : %u\n", passCount_);

    uint32_t total = dropCount_ + passCount_;
    if (total > 0) {
        std::printf("  Drop rate            : %.2f%%\n",
                    100.0f * dropCount_ / total);
    }
}

} // namespace ArborFlow
