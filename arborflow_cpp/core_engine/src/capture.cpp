#define _DEFAULT_SOURCE
#define _BSD_SOURCE

#include "../include/capture.hpp"
#include <cstdio>
#include <cstring>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sys/types.h>

/*
 * capture.cpp — ArborFlow Packet Capture Engine
 * -----------------------------------------------
 * libpcap callback parses raw frames into Packet structs and
 * pushes them into the lock-free ConcurrentQueue.
 *
 * Priority assignment:
 *   DNS  (UDP:53)         → 9
 *   HTTP/HTTPS (TCP:80/443) → 8
 *   Everything else       → 5
 */

namespace ArborFlow {

// ------------------------------------------------------------------ //
//  RAII destructor — stops capture if still running                  //
// ------------------------------------------------------------------ //

CaptureEngine::~CaptureEngine() {
    if (running_) stop();
}

// ------------------------------------------------------------------ //
//  libpcap packet callback (static — called per captured frame)      //
// ------------------------------------------------------------------ //

void CaptureEngine::packetHandler(u_char*                  user,
                                   const struct pcap_pkthdr* header,
                                   const u_char*             packet) {
    // `user` is our CaptureEngine* passed via pcap_loop
    CaptureEngine* ce = reinterpret_cast<CaptureEngine*>(user);

    // --- Parse Ethernet header ---
    const auto* eth = reinterpret_cast<const struct ether_header*>(packet);

    // Skip non-IP frames (e.g. ARP, VLAN)
    if (ntohs(eth->ether_type) != ETHERTYPE_IP) return;

    // --- Parse IP header ---
    const auto* ip_hdr = reinterpret_cast<const struct ip*>(
        packet + sizeof(struct ether_header));

    uint32_t src_ip  = ntohl(ip_hdr->ip_src.s_addr);
    uint32_t dst_ip  = ntohl(ip_hdr->ip_dst.s_addr);
    int      proto   = ip_hdr->ip_p;
    int      pkt_len = static_cast<int>(header->len);

    // --- Assign priority based on protocol and port ---
    int priority = 5; // default

    if (proto == IPPROTO_TCP) {
        const auto* tcp_hdr = reinterpret_cast<const struct tcphdr*>(
            reinterpret_cast<const u_char*>(ip_hdr) + (ip_hdr->ip_hl * 4));
        uint16_t dport = ntohs(tcp_hdr->th_dport);
        if (dport == 80 || dport == 443) priority = 8; // HTTP/HTTPS
    } else if (proto == IPPROTO_UDP) {
        const auto* udp_hdr = reinterpret_cast<const struct udphdr*>(
            reinterpret_cast<const u_char*>(ip_hdr) + (ip_hdr->ip_hl * 4));
        if (ntohs(udp_hdr->uh_dport) == 53) priority = 9; // DNS
    }

    // --- Build Packet and enqueue ---
    Packet pkt;
    pkt.src_ip   = src_ip;
    pkt.dest_ip  = dst_ip;
    pkt.protocol = proto;
    pkt.size     = pkt_len;
    pkt.priority = priority;

    if (!ce->queue_->enqueue(pkt)) {
        std::fprintf(stderr, "[Capture] Queue full — dropping packet\n");
    }
}

// ------------------------------------------------------------------ //
//  Capture thread entry point                                         //
// ------------------------------------------------------------------ //

void* CaptureEngine::threadFunc(void* arg) {
    auto* ce = static_cast<CaptureEngine*>(arg);
    // pcap_loop blocks until pcap_breakloop() is called in stop()
    pcap_loop(ce->handle_, -1, packetHandler, reinterpret_cast<u_char*>(ce));
    return nullptr;
}

// ------------------------------------------------------------------ //
//  Public API                                                         //
// ------------------------------------------------------------------ //

bool CaptureEngine::init(const std::string& device, ConcurrentQueue& queue) {
    device_ = device;
    queue_  = &queue;

    char errbuf[PCAP_ERRBUF_SIZE];
    handle_ = pcap_open_live(device_.c_str(), SNAPLEN, PROMISC, TIMEOUT, errbuf);
    if (!handle_) {
        std::fprintf(stderr, "[Capture] pcap_open_live failed: %s\n", errbuf);
        return false;
    }

    // Compile and apply BPF filter — kernel drops non-IP before we even see it
    struct bpf_program fp;
    const char filter[] = "ip";
    if (pcap_compile(handle_, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        std::fprintf(stderr, "[Capture] pcap_compile failed: %s\n",
                     pcap_geterr(handle_));
        pcap_close(handle_);
        handle_ = nullptr;
        return false;
    }

    if (pcap_setfilter(handle_, &fp) == -1) {
        std::fprintf(stderr, "[Capture] pcap_setfilter failed: %s\n",
                     pcap_geterr(handle_));
        pcap_freecode(&fp);
        pcap_close(handle_);
        handle_ = nullptr;
        return false;
    }

    pcap_freecode(&fp);
    std::printf("[Capture] Initialised on device: %s\n", device_.c_str());
    return true;
}

bool CaptureEngine::start() {
    if (!handle_ || running_) return false;

    running_ = true;
    if (pthread_create(&thread_, nullptr, threadFunc, this) != 0) {
        std::fprintf(stderr, "[Capture] Failed to create capture thread\n");
        running_ = false;
        return false;
    }

    std::printf("[Capture] Started on device %s\n", device_.c_str());
    return true;
}

void CaptureEngine::stop() {
    if (!running_) return;

    running_ = false;
    if (handle_) pcap_breakloop(handle_); // unblocks pcap_loop in thread

    // Always join to avoid resource leaks
    pthread_join(thread_, nullptr);

    if (handle_) {
        pcap_close(handle_);
        handle_ = nullptr;
    }

    std::printf("[Capture] Stopped\n");
}

void CaptureEngine::listDevices() {
    char       errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs = nullptr;

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::fprintf(stderr, "[Capture] pcap_findalldevs failed: %s\n", errbuf);
        return;
    }

    std::printf("Available network devices:\n");
    for (pcap_if_t* d = alldevs; d; d = d->next) {
        std::printf("  %s", d->name);
        if (d->description) std::printf(" (%s)", d->description);
        std::printf("\n");
    }

    pcap_freealldevs(alldevs);
}

} // namespace ArborFlow
