#pragma once
#include <cstdint>
#include <unordered_map>
#include <string>
#include "../scheduler/packet.hpp"

namespace ArborFlow {

struct FlowKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    int      protocol;

    bool operator==(const FlowKey& o) const {
        return src_ip == o.src_ip && dst_ip == o.dst_ip && protocol == o.protocol;
    }
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const {
        std::size_t h = k.src_ip;
        h ^= k.dst_ip  * 2654435761ULL;
        h ^= k.protocol * 40503ULL;
        return h;
    }
};

struct FlowStats {
    uint64_t packetCount = 0;
    uint64_t totalBytes  = 0;
    uint64_t firstSeen   = 0;
    uint64_t lastSeen    = 0;
    int      minSize     = 99999;
    int      maxSize     = 0;
};

class FlowAggregator {
public:
    explicit FlowAggregator(uint32_t exportThreshold = 100);

    // Feed a packet into the aggregator.
    // Returns true if a flow is ready to export to ML.
    bool ingest(const Packet& pkt, uint64_t nowEpoch);

    // Get the most recently completed flow as a CSV line
    // (matches the feature format expected by the ML model)
    std::string exportCSV() const;

    // Clear all flows (e.g. on reset)
    void reset();

private:
    std::unordered_map<FlowKey, FlowStats, FlowKeyHash> flows_;
    uint32_t    exportThreshold_;
    FlowKey     lastExportedKey_{};
    FlowStats   lastExportedStats_{};
};

} // namespace ArborFlow