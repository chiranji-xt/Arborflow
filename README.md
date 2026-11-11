<p align="center">
  <img src="docs/readme-banner.svg" alt="Arborflow" width="100%"/>
</p>

# Arborflow

High-Performance Network Processing Engine & Firewall built with Advanced Data Structures.

ArborFlow captures live network traffic via libpcap, filters packets through a two-layer IP blacklist
(BitVector prefix filter + vEB Tree exact-match filter), tracks active sessions via a splay tree, and
schedules packets by priority using a max-heap. It includes an optional Python ML backend (XGBoost +
Isolation Forest) that communicates with the C++ engine via IPC to detect and block attacks dynamically.

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Build](#build)
- [Run — Live Capture Mode](#run--live-capture-mode)
- [Run — IPC / ML Mode](#run--ipc--ml-mode)
- [Blacklist File Format](#blacklist-file-format)
- [Data Structures](#data-structures)
- [Python ML Backend](#python-ml-backend)
- [Makefile Targets](#makefile-targets)
- [Roadmap](#roadmap)
- [License](#license)

---

## Overview

**Arborflow** is a dual-mode network security engine / firewall system written in C++17 with an optional
Python machine-learning backend.

- **Mode 1 — Live Capture:** Captures packets from a network interface, applies a two-layer IP blacklist,
  tracks sessions, and schedules traffic by priority.
- **Mode 2 — IPC / ML Integration:** Runs as a subprocess controlled by a Python ML controller that sends
  `CHECK`, `BLOCK`, and `EXIT` commands over stdin/stdout to detect and block threats in real time.

---

## Features

- Live packet capture via **libpcap** (Ethernet/IP/TCP/UDP parsing)
- **Two-layer IP blacklist:**
  - Layer 1: BitVector — O(1) /16 prefix check (8 KB)
  - Layer 2: vEB Tree — O(1) amortised exact 32-bit IP match
- **Lock-free SPSC queue** for zero-contention packet passing between capture and processing threads
- **Splay tree** session tracker with idle session expiry
- **Max-heap** priority scheduler (DNS=9, HTTP=8, other=5)
- **IPC bridge** to Python ML backend (XGBoost + Isolation Forest anomaly detection)
- Web dashboard (`arborflow_dashboard.html`)
- Dataset-driven training (`Train_data.csv`, `Test_data.csv`)

---

## Architecture

```
Internet Traffic
      ↓
[CaptureEngine]   libpcap + pthread — parse Ethernet/IP/TCP/UDP/ICMP
      ↓
[ConcurrentQueue] Lock-free SPSC circular buffer (1024 packets)
      ↓
[Gatekeeper]
  Layer 1: BitVector   O(1) top-16-bit prefix blacklist
  Layer 2: VebTree     O(1) exact 32-bit IP blacklist
      ↓ (PASS only)
[SessionManager]  Splay tree — tracks active flows, expires idle sessions
      ↓
[Scheduler]       Max-heap — priority-based packet ordering
      ↓
Output Processing
```

ML integration adds a Python controller on top:

```
Python ML Controller
      ↓ (IPC: CHECK / BLOCK / EXIT)
C++ Engine (ipc mode)
      ↓
Training: XGBoost + Isolation Forest on Train_data.csv
```

---

## Project Structure

```
Arborflow/
├── .gitignore
├── README.md
└── arborflow_cpp/
    ├── core_engine/
    │   ├── main.cpp                    ← C++ entry point (live capture + IPC modes)
    │   ├── Makefile                    ← Build: g++, C++17, libpcap, pthreads
    │   ├── include/
    │   │   ├── bit_vector.hpp          ← Layer 1 prefix filter
    │   │   ├── veb_tree.hpp            ← Layer 2 exact-match filter
    │   │   ├── concurrent_queue.hpp    ← Lock-free SPSC queue
    │   │   ├── gatekeeper.hpp          ← Two-layer IP filter pipeline
    │   │   ├── capture.hpp             ← libpcap packet capture engine
    │   │   ├── splay_tree.hpp          ← Session tracker (self-balancing BST)
    │   │   ├── flow_aggregator.hpp     ← Flow aggregation (future phase)
    │   │   └── ml_bridge.hpp           ← ML bridge (future phase)
    │   ├── src/
    │   │   ├── bit_vector.cpp
    │   │   ├── veb_tree.cpp
    │   │   ├── concurrent_queue.cpp
    │   │   ├── gatekeeper.cpp
    │   │   ├── capture.cpp
    │   │   ├── splay_tree.cpp
    │   │   ├── flow_aggregator.cpp
    │   │   └── ml_bridge.cpp
    │   ├── scheduler/
    │   │   ├── packet.hpp              ← Packet struct definition
    │   │   ├── scheduler.hpp           ← Max-heap priority queue
    │   │   └── scheduler.cpp
    │   └── dashboard/
    │       └── arborflow_dashboard.html
    ├── ml_backend/
    │   ├── train_model.py              ← Trains XGBoost + Isolation Forest model
    │   ├── integrated_firewall.py      ← Python ML controller (IPC bridge)
    │   ├── requirements.txt            ← Python dependencies
    │   ├── integrated_firewall.py.backup.py
    │   └── integrated_firewall.py.save
    ├── dataset/
    │   ├── Train_data.csv              ← Training dataset (class: normal/anomaly)
    │   └── Test_data.csv               ← Test dataset
    └── README.md                       ← C++ edition notes (C → C++ changes)
```

---

## Prerequisites

### C++ Engine (Linux / Ubuntu / Debian)

```bash
sudo apt update
sudo apt install libpcap-dev g++ make
```

### C++ Engine (macOS)

```bash
brew install libpcap
# g++ is provided by Xcode Command Line Tools
```

### Python ML Backend

```bash
pip install -r arborflow_cpp/ml_backend/requirements.txt
```

Dependencies: `scikit-learn`, `numpy`, `requests`, `joblib`, `pandas`, `xgboost`

---

## Build

```bash
cd Arborflow/arborflow_cpp/core_engine
make
```

This produces the `arborflow` binary.

---

## Run — Live Capture Mode

Requires root (packet capture needs raw socket access).

```bash
# Without blacklist
sudo ./arborflow <network_device>

# With a blacklist file (one IP per line)
sudo ./arborflow <network_device> blacklist.txt
```

### Find your network device name

```bash
ip link show        # Linux
ifconfig            # macOS
```

Example:

```bash
sudo ./arborflow eth0
sudo ./arborflow eth0 blacklist.txt
```

---

## Run — IPC / ML Mode

Start the C++ engine in IPC mode:

```bash
./arborflow ipc
```

The engine reads commands from stdin:

| Command | Description |
|---------|-------------|
| `CHECK <ip>` | Returns `PASS` or `DROP` based on blacklist |
| `BLOCK <ip>` | Adds IP to the vEB tree watchlist |
| `EXIT` | Graceful shutdown |

Then run the Python ML controller:

```bash
cd Arborflow/arborflow_cpp/ml_backend
pip install -r requirements.txt
python3 train_model.py          # Train and save hybrid_model.pkl
python3 integrated_firewall.py  # Boot C++ engine in IPC mode; run ML detection loop
```

The `integrated_firewall.py` script loads the trained XGBoost + Isolation Forest models, boots the C++
engine in IPC mode, streams traffic, scores packets with ML, and sends `BLOCK` commands for detected
threats.

---

## Blacklist File Format

One IP address per line. Lines starting with `#` are comments. Dotted-decimal and hex formats are supported.

```
# Lines starting with # are comments
192.168.1.100
10.0.0.55
0xC0A80101         # hex format also supported
```

---

## Data Structures

| Structure | Location | Complexity | Purpose |
|-----------|----------|------------|---------|
| BitVector | Layer 1 filter | O(1) | Fast /16 prefix blacklist (8 KB) |
| RS-vEB Tree | Layer 2 filter | O(1) amortised | Exact 32-bit IP blacklist |
| Lock-free SPSC Queue | Thread boundary | O(1) | Zero-contention packet passing |
| Max Heap | Scheduler | O(log n) | Priority-based packet ordering |
| Splay Tree | Session tracker | O(log n) amortised | Active connection cache |

---

## Makefile Targets

Run from `arborflow_cpp/core_engine/`:

| Target | Description |
|--------|-------------|
| `make` | Build the `arborflow` binary |
| `make clean` | Remove build artifacts |
| `make check` | Syntax check without linking |
| `make devices` | List available network devices |
| `make dashboard` | Open `dashboard/arborflow_dashboard.html` in browser |

---

## Roadmap

- [ ] Fibonacci Heap for advanced QoS (dynamic priority updates)
- [ ] ML flow aggregator + Python IPC bridge
- [ ] XDP/eBPF kernel offload for Gbps+ speeds
- [ ] Full port extraction in SessionKey (from TCP/UDP headers)
- [ ] Benchmarking suite on real pcap traces
- [ ] Production deployment guide

---

## License

This project is provided as-is. See the repository for any licensing terms.
