#include "../include/flow_aggregator.hpp"
#include <ctime>
#include <sstream>
#include <iomanip>

namespace ArborFlow {

FlowAggregator::FlowAggregator(uint32_t exportThreshold)
    : exportThreshold_(exportThreshold) {}

bool FlowAggregator::ingest(const Packet& pkt, uint64_t nowEpoch) {
    FlowKey key{ pkt.src_ip, pkt.dest_ip, pkt.protocol };
    auto& stats = flows_[key];

    if (stats.packetCount == 0) stats.firstSeen = nowEpoch;
    stats.packetCount++;
    stats.totalBytes += pkt.size;
    stats.lastSeen    = nowEpoch;
    if (pkt.size < stats.minSize) stats.minSize = pkt.size;
    if (pkt.size > stats.maxSize) stats.maxSize = pkt.size;

    // Export flow when it hits the threshold
    if (stats.packetCount >= exportThreshold_) {
        lastExportedKey_   = key;
        lastExportedStats_ = stats;
        flows_.erase(key);
        return true; // Ready for ML scoring
    }
    return false;
}

std::string FlowAggregator::exportCSV() const {
    // Feature format: src_ip,dst_ip,protocol,packet_count,
    //                 total_bytes,duration_sec,avg_size,min_size,max_size
    auto& s = lastExportedStats_;
    uint64_t duration = (s.lastSeen > s.firstSeen) ? (s.lastSeen - s.firstSeen) : 1;
    double   avgSize  = static_cast<double>(s.totalBytes) / s.packetCount;

    std::ostringstream oss;
    oss << lastExportedKey_.src_ip  << ","
        << lastExportedKey_.dst_ip  << ","
        << lastExportedKey_.protocol << ","
        << s.packetCount << ","
        << s.totalBytes  << ","
        << duration      << ","
        << std::fixed << std::setprecision(2) << avgSize << ","
        << s.minSize << ","
        << s.maxSize;
    return oss.str();
}

void FlowAggregator::reset() {
    flows_.clear();
}

} // namespace ArborFlow