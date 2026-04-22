#pragma once
#include <pcap.h>
#include <pthread.h>
#include <string>
#include "concurrent_queue.hpp"

/*
 * capture.hpp — ArborFlow Packet Capture Engine
 * -----------------------------------------------
 * Uses libpcap to sniff packets from a network interface.
 *
 *  1. Opens the interface in promiscuous mode (captures ALL traffic).
 *  2. Applies a BPF kernel filter (IP packets only).
 *  3. Parses Ethernet → IP → TCP/UDP headers per packet.
 *  4. Assigns priorities based on protocol/port.
 *  5. Pushes packets into the ConcurrentQueue for the filter thread.
 *  6. Runs the pcap capture loop in a background pthread.
 *
 * C++ improvements over C version:
 *   - RAII: destructor calls stop() automatically if still running
 *   - std::string replaces char* device (no strdup/free)
 *   - No raw malloc; CaptureEngine is a stack/heap object
 *   - static listDevices() is a class method, not a free function
 */

namespace ArborFlow {

class CaptureEngine {
public:
    static constexpr int SNAPLEN = 65535; // Max bytes per packet (64 KB)
    static constexpr int PROMISC = 1;     // Promiscuous mode on
    static constexpr int TIMEOUT = 1000;  // Read timeout in ms

    CaptureEngine() = default;
    ~CaptureEngine();

    // Non-copyable, non-movable (owns pthread and pcap handle)
    CaptureEngine(const CaptureEngine&)            = delete;
    CaptureEngine& operator=(const CaptureEngine&) = delete;

    /*
     * init(device, queue) — Initialise capture on `device`.
     *                       Returns true on success.
     * start()             — Begin capture in background thread.
     *                       Returns true on success.
     * stop()              — Signal pcap_breakloop, join thread, cleanup.
     * listDevices()       — Print available network interfaces.
     */
    bool init(const std::string& device, ConcurrentQueue& queue);
    bool start();
    void stop();

    static void listDevices();

    bool isRunning() const noexcept { return running_; }

private:
    pcap_t*          handle_  = nullptr;
    std::string      device_;
    ConcurrentQueue* queue_   = nullptr;
    pthread_t        thread_  = 0;
    bool             running_ = false;

    // libpcap callback — called per captured packet
    static void packetHandler(u_char* user,
                               const struct pcap_pkthdr* header,
                               const u_char* packet);

    // pthread entry point
    static void* threadFunc(void* arg);
};

} // namespace ArborFlow
