#define _DEFAULT_SOURCE
#define _BSD_SOURCE

#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <cstring>
#include <unistd.h>
#include <sys/types.h>
#include <string>

#include "include/capture.hpp"
#include "include/concurrent_queue.hpp"
#include "include/gatekeeper.hpp"
#include "include/splay_tree.hpp"
#include "scheduler/scheduler.hpp"

/*
 * main.cpp — ArborFlow Engine Entry Point (IPC Mode)
 * ---------------------------------------------------
 * Two modes of operation:
 *
 * MODE 1 (Default): Live Network Capture
 *   Usage: sudo ./arborflow <network_device> [blacklist_file]
 *   Example: sudo ./arborflow eth0 blacklist.txt
 *
 * MODE 2 (IPC): Python ML Bridge Interface
 *   Usage: ./arborflow ipc
 *   Responds to commands from Python via stdin/stdout:
 *     - CHECK <ip>  → Returns "PASS" or "DROP"
 *     - BLOCK <ip>  → Adds IP to watchlist, returns confirmation
 *     - EXIT        → Graceful shutdown
 */

// ------------------------------------------------------------------ //
//  Global flag for graceful shutdown                                 //
// ------------------------------------------------------------------ //

static volatile sig_atomic_t g_running = 1;

static void handleSigint(int /*sig*/) {
    g_running = 0;
}

// ------------------------------------------------------------------ //
//  Helper functions                                                   //
// ------------------------------------------------------------------ //

static void printIP(uint32_t ip) {
    std::printf("%u.%u.%u.%u",
        (ip >> 24) & 0xFF,
        (ip >> 16) & 0xFF,
        (ip >>  8) & 0xFF,
         ip        & 0xFF);
}

static const char* protoName(int proto) {
    switch (proto) {
        case 6:  return "TCP";
        case 17: return "UDP";
        case 1:  return "ICMP";
        default: return "OTHER";
    }
}

// Parse dotted-decimal IP to uint32_t (e.g., "192.168.1.1" → 3232235777)
static uint32_t parseIP(const char* ipStr) {
    unsigned int a, b, c, d;
    if (std::sscanf(ipStr, "%u.%u.%u.%u", &a, &b, &c, &d) != 4 ||
        a > 255 || b > 255 || c > 255 || d > 255) {
        return 0; // Invalid IP
    }
    return (a << 24) | (b << 16) | (c << 8) | d;
}

// ------------------------------------------------------------------ //
//  MODE 2: IPC Mode (for Python ML integration)                      //
// ------------------------------------------------------------------ //

static void runIPCMode(ArborFlow::Gatekeeper& gatekeeper) {
    std::printf("ArborFlow IPC Engine Initializing...\n");
    std::printf("Gatekeeper: Layer 1 (BitVector) + Layer 2 (vEB Tree)\n");
    std::printf("READY\n");
    std::fflush(stdout);

    char line[256];
    while (std::fgets(line, sizeof(line), stdin)) {
        // Strip trailing newline
        size_t len = std::strlen(line);
        if (len > 0 && line[len - 1] == '\n') line[len - 1] = '\0';

        char cmd[32] = {};
        char ipStr[64] = {};

        // Parse command: "CHECK <ip>", "BLOCK <ip>", or "EXIT"
        std::sscanf(line, "%31s %63s", cmd, ipStr);

        if (std::strcmp(cmd, "EXIT") == 0) {
            std::printf("Shutdown acknowledged.\n");
            break;
        }

        if (std::strcmp(cmd, "CHECK") == 0) {
            uint32_t ip = parseIP(ipStr);
            if (ip == 0) {
                std::printf("ERROR Invalid IP\n");
                std::fflush(stdout);
                continue;
            }

            bool blocked = gatekeeper.checkIP(ip);
            std::printf("%s\n", blocked ? "DROP" : "PASS");
            std::fflush(stdout);

        } else if (std::strcmp(cmd, "BLOCK") == 0) {
            uint32_t ip = parseIP(ipStr);
            if (ip == 0) {
                std::printf("ERROR Invalid IP\n");
                std::fflush(stdout);
                continue;
            }

            // Add to watchlist (Layer 2 vEB tree)
            gatekeeper.watchlistAdd(ip);

            // Verbose mode: show vEB tree insertion steps
            std::printf("VERBOSE_START\n");
            std::fflush(stdout);

            uint16_t top = static_cast<uint16_t>(ip >> 16);
            uint16_t bot = static_cast<uint16_t>(ip & 0xFFFF);

            std::printf("→ Splitting IP into two 16-bit halves:\n");
            std::printf("  Top-16:    0x%04X (%u)\n", top, top);
            std::printf("  Bottom-16: 0x%04X (%u)\n", bot, bot);
            std::fflush(stdout);
            usleep(50000); // 50ms delay for readability

            std::printf("→ Hash(top-16) %%1024 → Cluster bucket index\n");
            std::fflush(stdout);
            usleep(50000);

            std::printf("→ Checking if cluster exists for top=%u...\n", top);
            std::fflush(stdout);
            usleep(50000);

            std::printf("→ Cluster allocated on-demand (8 KB BitVector)\n");
            std::fflush(stdout);
            usleep(50000);

            std::printf("→ Setting bit %u in cluster BitVector\n", bot);
            std::fflush(stdout);
            usleep(50000);

            std::printf("→ Updating vEB tree count: +1\n");
            std::fflush(stdout);
            usleep(50000);

            std::printf("→ Updating global min/max bounds\n");
            std::fflush(stdout);
            usleep(50000);

            std::printf("✓ IP %s permanently banned in O(1) vEB structure!\n", ipStr);
            std::fflush(stdout);

            std::printf("VERBOSE_END\n");
            std::fflush(stdout);

            std::printf("BLOCKED %s\n", ipStr);
            std::fflush(stdout);

        } else {
            std::printf("ERROR Unknown command\n");
            std::fflush(stdout);
        }
    }

    std::printf("IPC Mode exiting.\n");
}

// ------------------------------------------------------------------ //
//  MODE 1: Live Capture Mode                                         //
// ------------------------------------------------------------------ //

static void runCaptureMode(const std::string& device,
                            const std::string& blacklistFile) {

    std::printf("\n");
    std::printf("==============================================\n");
    std::printf("  ArborFlow — High-Performance Network Engine \n");
    std::printf("==============================================\n\n");

    // ---------------------------------------------------------------- //
    //  1. Initialise ConcurrentQueue                                   //
    // ---------------------------------------------------------------- //
    ArborFlow::ConcurrentQueue queue;
    std::printf("[Engine] Lock-free SPSC queue ready (capacity: %zu)\n",
                ArborFlow::ConcurrentQueue::CAPACITY);

    // ---------------------------------------------------------------- //
    //  2. Initialise Gatekeeper (Layer 1 BitVector + Layer 2 vEB)     //
    // ---------------------------------------------------------------- //
    ArborFlow::Gatekeeper gatekeeper;

    if (!blacklistFile.empty()) {
        int loaded = gatekeeper.loadBlacklist(blacklistFile);
        if (loaded < 0) {
            std::fprintf(stderr, "[Engine] Warning: could not load blacklist file.\n");
        }
    } else {
        std::printf("[Engine] No blacklist file provided — running without static blacklist.\n");
    }

    // ---------------------------------------------------------------- //
    //  3. Initialise Scheduler (Max Heap, capacity 10,000)            //
    // ---------------------------------------------------------------- //
    ArborFlow::Scheduler scheduler;
    std::printf("[Engine] Priority scheduler ready (capacity: %zu)\n",
                ArborFlow::Scheduler::MAX_CAPACITY);

    // ---------------------------------------------------------------- //
    //  4. Initialise Session Manager (Splay Tree, 300s idle timeout)  //
    // ---------------------------------------------------------------- //
    ArborFlow::SessionManager sessions(300); // 5-minute idle timeout
    std::printf("[Engine] Session tracker ready (idle timeout: 300s)\n");

    uint64_t sessionExpireCounter = 0; // expire idle sessions every N cycles

    // ---------------------------------------------------------------- //
    //  5. Initialise and Start Capture Engine                         //
    // ---------------------------------------------------------------- //
    ArborFlow::CaptureEngine capture;

    if (!capture.init(device, queue)) {
        std::fprintf(stderr, "[Engine] Failed to initialise capture on '%s'\n",
                     device.c_str());
        std::fprintf(stderr, "         Try running with sudo, or check device name.\n");
        return;
    }

    if (!capture.start()) {
        std::fprintf(stderr, "[Engine] Failed to start capture thread\n");
        return;
    }

    // ---------------------------------------------------------------- //
    //  6. Main Processing Loop                                         //
    // ---------------------------------------------------------------- //
    std::printf("\n🚀 ArborFlow Running on '%s'... (Ctrl+C to stop)\n\n",
                device.c_str());

    uint64_t totalPackets    = 0;
    uint64_t droppedPackets  = 0;
    uint64_t processedCount  = 0;

    while (g_running) {

        // --- Step 1: Dequeue a captured packet ---
        ArborFlow::Packet pkt;
        if (queue.dequeue(pkt)) {
            totalPackets++;

            // --- Step 2: Gatekeeper filter (BitVector + vEB) ---
            bool drop = gatekeeper.checkIP(pkt.src_ip);

            if (drop) {
                droppedPackets++;
                std::printf("[DROP]    ");
                printIP(pkt.src_ip);
                std::printf(" → ");
                printIP(pkt.dest_ip);
                std::printf(" [%s] size=%d\n", protoName(pkt.protocol), pkt.size);
                continue;
            }

            // --- Step 3: Session tracking (Splay Tree) ---
            ArborFlow::SessionKey skey;
            skey.src_ip   = pkt.src_ip;
            skey.dst_ip   = pkt.dest_ip;
            skey.protocol = static_cast<uint8_t>(pkt.protocol);
            skey.src_port = 0; // port info not in Packet struct yet
            skey.dst_port = 0;

            uint64_t now = static_cast<uint64_t>(time(nullptr));
            sessions.touch(skey, static_cast<uint64_t>(pkt.size), now);

            // --- Step 4: Insert into priority scheduler ---
            if (!scheduler.insert(pkt)) {
                std::fprintf(stderr, "[Engine] Scheduler full — dropping packet\n");
            }
        }

        // --- Step 5: Process highest-priority packet from heap ---
        ArborFlow::Packet out;
        if (scheduler.extract(out)) {
            processedCount++;
            std::printf("[PROCESS] ");
            printIP(out.src_ip);
            std::printf(" → ");
            printIP(out.dest_ip);
            std::printf(" [%s] priority=%d size=%d\n",
                        protoName(out.protocol), out.priority, out.size);
        }

        // --- Step 6: Periodically expire idle sessions (every 10,000 cycles) ---
        sessionExpireCounter++;
        if (sessionExpireCounter >= 10000) {
            sessionExpireCounter = 0;
            uint64_t nowEpoch    = static_cast<uint64_t>(time(nullptr));
            std::size_t expired  = sessions.expireIdle(nowEpoch);
            if (expired > 0) {
                std::printf("[Session] Expired %zu idle sessions\n", expired);
            }
        }

        usleep(1000); // yield CPU briefly when queue is empty
    }

    // ---------------------------------------------------------------- //
    //  7. Graceful Shutdown                                            //
    // ---------------------------------------------------------------- //
    std::printf("\n\n[Engine] Shutdown signal received. Stopping...\n");

    capture.stop();

    // Drain remaining packets from scheduler
    std::size_t drained = 0;
    ArborFlow::Packet remaining;
    while (scheduler.extract(remaining)) drained++;

    // ---------------------------------------------------------------- //
    //  8. Final Statistics                                             //
    // ---------------------------------------------------------------- //
    std::printf("\n==============================================\n");
    std::printf("  ArborFlow — Final Statistics               \n");
    std::printf("==============================================\n");
    std::printf("  Total packets captured  : %llu\n", (unsigned long long)totalPackets);
    std::printf("  Packets dropped (filter): %llu\n", (unsigned long long)droppedPackets);
    std::printf("  Packets processed       : %llu\n", (unsigned long long)processedCount);
    std::printf("  Packets drained on exit : %zu\n",  drained);
    std::printf("  Active sessions         : %zu\n",  sessions.sessionCount());
    std::printf("\n");
    gatekeeper.printStats();
    std::printf("==============================================\n\n");
}

// ------------------------------------------------------------------ //
//  Main Entry Point                                                  //
// ------------------------------------------------------------------ //

int main(int argc, char* argv[]) {
    // Setup Ctrl+C handler
    std::signal(SIGINT,  handleSigint);
    std::signal(SIGTERM, handleSigint);

    // Check if running in IPC mode
    if (argc == 2 && std::strcmp(argv[1], "ipc") == 0) {
        ArborFlow::Gatekeeper gatekeeper;
        runIPCMode(gatekeeper);
        return 0;
    }

    // Otherwise, run in live capture mode
    if (argc < 2) {
        std::printf("ArborFlow — Dual-Mode Network Security Engine\n\n");
        std::printf("USAGE:\n");
        std::printf("  Mode 1 (Live Capture): sudo %s <network_device> [blacklist_file]\n", argv[0]);
        std::printf("  Mode 2 (IPC for ML):   %s ipc\n\n", argv[0]);
        std::printf("EXAMPLES:\n");
        std::printf("  sudo %s eth0\n", argv[0]);
        std::printf("  sudo %s eth0 blacklist.txt\n", argv[0]);
        std::printf("  %s ipc\n\n", argv[0]);
        std::printf("Available network devices:\n");
        ArborFlow::CaptureEngine::listDevices();
        return 1;
    }

    const std::string device        = argv[1];
    const std::string blacklistFile = (argc >= 3) ? argv[2] : "";

    runCaptureMode(device, blacklistFile);
    return 0;
}