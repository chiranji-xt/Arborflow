# ArborFlow — C++ Edition

High-Performance Network Processing Engine built with Advanced Data Structures.

---

## What Changed from C → C++

| Module | C Approach | C++ Approach |
|---|---|---|
| Memory management | `malloc` / `free` | RAII — `std::vector`, `std::unique_ptr`, destructors |
| Hash map (vEB) | Hand-rolled FNV-1a chaining | `std::unordered_map` |
| Atomic queue | `C11 atomic_uint` | `std::atomic<uint32_t>` |
| Circular buffer | Raw C array | `std::array<Packet, N>` |
| Heap array | Raw C array | `std::array<Packet, N>` |
| Peek result | Raw pointer (can be null) | `std::optional<Packet>` |
| Error handling | Return codes + `NULL` | Exceptions for init, booleans for runtime |
| Session expire | Manual `SessionKeyBuffer` + realloc | `std::vector<SessionKey>` |
| Namespacing | File-level (no namespaces) | `namespace ArborFlow` throughout |
| Structs | Plain C structs | Classes with encapsulation and const-correctness |

---

## Project Structure

```
arborflow_cpp/
├── main.cpp                    ← Full pipeline entry point
├── Makefile
├── include/
│   ├── bit_vector.hpp          ← Layer 1 filter (O(1) prefix check)
│   ├── veb_tree.hpp            ← Layer 2 filter (O(1) exact match)
│   ├── concurrent_queue.hpp    ← Lock-free SPSC queue
│   ├── gatekeeper.hpp          ← Two-layer IP filter pipeline
│   ├── capture.hpp             ← libpcap packet capture engine
│   └── splay_tree.hpp          ← Session tracker (self-balancing BST)
├── src/
│   ├── bit_vector.cpp
│   ├── veb_tree.cpp
│   ├── concurrent_queue.cpp
│   ├── gatekeeper.cpp
│   ├── capture.cpp
│   └── splay_tree.cpp
└── scheduler/
    ├── packet.hpp              ← Packet struct definition
    ├── scheduler.hpp           ← Max-heap priority queue
    └── scheduler.cpp
```

---

## Full Pipeline

```
Internet Traffic
      ↓
[CaptureEngine]          libpcap + pthread — parse Ethernet/IP/TCP/UDP
      ↓
[ConcurrentQueue]        Lock-free SPSC circular buffer (1024 packets)
      ↓
[Gatekeeper]
  Layer 1: BitVector     O(1) top-16-bit prefix check (8 KB)
  Layer 2: VebTree       O(1) exact 32-bit IP match
      ↓ (PASS only)
[SessionManager]         Splay tree — tracks active flows, expires idle
      ↓
[Scheduler]              Max-heap — priority order (DNS=9, HTTP=8, other=5)
      ↓
Output Processing
```

---

## Build & Run

### Prerequisites

```bash
# Ubuntu / Debian
sudo apt install libpcap-dev g++ make

# macOS
brew install libpcap
# g++ is provided by Xcode Command Line Tools
```

### Build

```bash
cd arborflow_cpp
make
```

### Run

```bash
# Without blacklist
sudo ./arborflow eth0

# With a blacklist file (one IP per line)
sudo ./arborflow eth0 blacklist.txt
```

### Find your network device name

```bash
ip link show        # Linux
ifconfig            # macOS
```

### Blacklist file format

```
# Lines starting with # are comments
192.168.1.100
10.0.0.55
0xC0A80101         # hex format also supported
```

---

## Data Structures Used

| Structure | Location | Complexity | Purpose |
|---|---|---|---|
| BitVector | Layer 1 filter | O(1) | Fast /16 prefix blacklist (8 KB) |
| RS-vEB Tree | Layer 2 filter | O(1) amortised | Exact 32-bit IP blacklist |
| Lock-free SPSC Queue | Thread boundary | O(1) | Zero-contention packet passing |
| Max Heap | Scheduler | O(log n) | Priority-based packet ordering |
| Splay Tree | Session tracker | O(log n) amortised | Active connection cache |

---

## Pending Work (Future Phases)

- [ ] Fibonacci Heap for advanced QoS (dynamic priority updates)
- [ ] ML flow aggregator + Python IPC bridge
- [ ] XDP/eBPF kernel offload for Gbps+ speeds
- [ ] Full port extraction in SessionKey (from TCP/UDP headers)
- [ ] Benchmarking suite on real pcap traces
- [ ] Production deployment guide
