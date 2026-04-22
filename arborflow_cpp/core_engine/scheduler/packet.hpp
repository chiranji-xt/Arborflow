#pragma once
#include <cstdint>

/*
 * packet.hpp — ArborFlow Packet Definition
 * -----------------------------------------
 * Represents a single captured network packet with metadata
 * extracted from Ethernet/IP/TCP/UDP headers.
 */

namespace ArborFlow {

struct Packet {
    uint32_t src_ip   = 0;
    uint32_t dest_ip  = 0;
    int      protocol = 0;
    int      size     = 0;
    int      priority = 0;
};

} // namespace ArborFlow
