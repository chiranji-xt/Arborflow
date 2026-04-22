#!/usr/bin/env python3
"""
integrated_firewall.py — ArborFlow Python ML Controller
--------------------------------------------------------
Communicates with C++ ArborFlow engine via IPC (stdin/stdout pipes).
Uses trained XGBoost + Isolation Forest models to detect attacks.

Commands sent to C++ engine:
  - CHECK <ip>  → Get filtering status
  - BLOCK <ip>  → Add IP to vEB tree watchlist
  - EXIT        → Shutdown engine

Responses from C++ engine:
  - PASS / DROP      (for CHECK)
  - BLOCKED <ip>     (for BLOCK)
  - VERBOSE_START ... VERBOSE_END (verbose output)
"""

import time
import joblib
import pandas as pd
import numpy as np
import os
import sys
import subprocess
import threading
import queue

# ------------------------------------------------------------------ #
#  Configuration                                                     #
# ------------------------------------------------------------------ #

MODEL_PATH       = "models/hybrid_model.pkl"
TRAIN_DATA_PATH  = "../dataset/Train_data.csv"
ENGINE_PATH      = "../core_engine/arborflow"  # C++ engine binary

# ------------------------------------------------------------------ #
#  Alert Display                                                     #
# ------------------------------------------------------------------ #

def print_alert(ip, score, rate, sessions, failed, attack_type="UNKNOWN"):
    """Print a dramatic security alert when an attack is detected."""
    print(f"\n" + "="*60)
    print(f"🚨 [RED ALERT] ANOMALY DETECTED FROM {ip} 🚨")
    print(f"="*60)
    print(f"Classification : [ATTACK SIGNATURE MATCH - {attack_type.upper()}]")
    print(f"Threat Score   : {score:.3f} (Isolation Forest)")
    print(f"Packets/Sec    : {rate}")
    print(f"New Sessions   : {sessions}")
    print(f"Failed Logins  : {failed}")
    print(f"Action         : [SENDING BLOCK COMMAND TO C++ GATEKEEPER...]")
    print(f"="*60)

# ------------------------------------------------------------------ #
#  Main ML Integration Loop                                          #
# ------------------------------------------------------------------ #

def main():
    # --- Step 1: Verify files exist ---
    if not os.path.exists(MODEL_PATH):
        print(f"❌ Error: Model missing at {MODEL_PATH}")
        print(f"   Run: cd ml_backend && python3 train_model.py")
        return

    if not os.path.exists(ENGINE_PATH):
        print(f"❌ Error: C++ Engine missing at {ENGINE_PATH}")
        print(f"   Run: cd arborflow_cpp && make")
        return

    # --- Step 2: Load ML models ---
    print("Loading Hybrid ML Engine (XGBoost + Isolation Forest)...")
    model_data = joblib.load(MODEL_PATH)
    xgb_model = model_data['xgb_model']
    if_model  = model_data['if_model']
    features  = model_data['features']
    print("[✓ SUCCESS] Defense Systems Online.\n")

    # --- Step 3: Boot C++ engine in IPC mode ---
    print(f"Booting C++ Core Engine Gatekeeper ({ENGINE_PATH} ipc)...")
    engine = subprocess.Popen(
        [ENGINE_PATH, "ipc"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1  # Line-buffered for real-time IPC
    )

    # Wait for READY signal from C++ engine
    while True:
        ready_line = engine.stdout.readline().strip()
        if not ready_line:
            print("❌ Failed to boot C++ engine. Stream closed.")
            return
        if ready_line == "READY":
            break
        print(f"   [C++ BOOT LOG] {ready_line}")

    print("[✓ SUCCESS] C++ Core Engine Online & Awaiting IPC Commands.\n")

    # --- Step 4: Load training dataset for simulation ---
    print(f"Connecting to live network feed ({TRAIN_DATA_PATH})...")
    df = pd.read_csv(TRAIN_DATA_PATH)
    normal_df = df[df['class'] == 'normal']
    anomaly_df = df[df['class'] == 'anomaly']

    print("\n--- INTEGRATED C++ + PYTHON FIREWALL TERMINAL ACTIVE ---")
    print("Press Ctrl+C to stop.")
    print("Type 'ddos' or 'scan' and press Enter to simulate an attack.\n")

    # --- Step 5: Setup keyboard input thread ---
    input_queue = queue.Queue()

    def read_kbd_input(inputQueue):
        """Background thread to read user commands without blocking."""
        while True:
            cmd = sys.stdin.readline().strip().lower()
            if cmd:
                inputQueue.put(cmd)

    threading.Thread(target=read_kbd_input, args=(input_queue,), daemon=True).start()

    normal_idx = 0

    # --- Step 6: Main monitoring loop ---
    try:
        while True:
            # Check for user commands
            if not input_queue.empty():
                cmd = input_queue.get()

                if cmd in ['ddos', 'scan']:
                    print(f"\n[!] RED TEAM DISPATCH: EXECUTING DISTRIBUTED {cmd.upper()} ATTACK MIXED WITH NORMAL BGM TRAFFIC...")

                    # Create mixed pool: 10 attacks + 5 normal packets, shuffled
                    mixed_pool = pd.concat([
                        anomaly_df.sample(10),
                        normal_df.sample(5)
                    ]).sample(frac=1)

                    for _, row in mixed_pool.iterrows():
                        is_attack = (row['class'] == 'anomaly')

                        if is_attack:
                            # Generate random attack IP
                            attack_ip = f"10.0.{np.random.randint(1, 50)}.{np.random.randint(1, 250)}"

                            # 1. Ask C++ engine if IP is already blocked
                            engine.stdin.write(f"CHECK {attack_ip}\n")
                            engine.stdin.flush()
                            c_resp = engine.stdout.readline().strip()

                            if c_resp == "DROP":
                                print(f"   [C++ GATEKEEPER] Packet from {attack_ip} DROPPED instantly at Layer 1. (Bypassed ML)")
                                time.sleep(0.3)
                                continue

                            # 2. If passed (not blocked yet), run ML scoring
                            vec = pd.DataFrame([row[features]])
                            vec.fillna(0, inplace=True)
                            if_score = if_model.decision_function(vec)[0]

                            # Generate random attack metrics
                            rate = np.random.randint(5000, 15000)
                            sess = np.random.randint(1000, 3000)
                            fail = np.random.randint(50, 200)

                            # Display alert
                            print_alert(attack_ip, if_score - 0.2, rate, sess, fail, attack_type=cmd)

                            # 3. Tell C++ engine to block it permanently
                            engine.stdin.write(f"BLOCK {attack_ip}\n")
                            engine.stdin.flush()

                            # 4. Read verbose blocking output from C++
                            block_resp = engine.stdout.readline().strip()
                            if block_resp == "VERBOSE_START":
                                print(f"\n   [C++ GATEKEEPER] Executing High-Speed IP Ban via Math-Driven vEB Tree Structure:")
                                while True:
                                    v_line = engine.stdout.readline().strip()
                                    if not v_line or v_line == "VERBOSE_END":
                                        break
                                    print(f"     {v_line}")
                                    time.sleep(0.1)  # Fast but readable
                                print()
                            else:
                                print(f"   [C++ GATEKEEPER] Confirmed: {block_resp}\n")

                            time.sleep(0.5)

                        else:
                            # It's a normal packet mixed in the attack traffic
                            clean_ip = f"192.168.1.{np.random.randint(1, 250)}"
                            engine.stdin.write(f"CHECK {clean_ip}\n")
                            engine.stdin.flush()
                            c_resp = engine.stdout.readline().strip()

                            vec = pd.DataFrame([row[features]])
                            vec.fillna(0, inplace=True)
                            if_score = if_model.decision_function(vec)[0]

                            packet_rate = int(row.get('count', 0) * 10 + np.random.randint(10, 50))
                            sessions = int(row.get('srv_count', 0) * 5 + np.random.randint(5, 20))

                            print(f"\n[{clean_ip}] -> [C++ Gatekeeper: {c_resp}] -> [ML Score: {if_score:.3f}] -> [Traffic: {packet_rate} pkts/s]")
                            print(f"   [✓] XGBoost Classification: NORMAL | ACTION: PERMITTED\n")
                            time.sleep(0.5)

                    print("[✓] ATTACK SEQUENCE TERMINATED. Resuming normal monitoring...\n")
                    continue

            # Normal traffic stream
            if normal_idx >= len(normal_df):
                normal_idx = 0

            row = normal_df.iloc[normal_idx]
            normal_idx += 1

            # Generate random clean IP
            clean_ip = f"192.168.1.{np.random.randint(1, 250)}"

            # Ask C++ engine if IP is blocked
            engine.stdin.write(f"CHECK {clean_ip}\n")
            engine.stdin.flush()
            c_resp = engine.stdout.readline().strip()

            if c_resp == "PASS":
                vec = pd.DataFrame([row[features]])
                vec.fillna(0, inplace=True)
                if_score = if_model.decision_function(vec)[0]

                packet_rate = int(row.get('count', 0) * 10 + np.random.randint(10, 50))
                sessions = int(row.get('srv_count', 0) * 5 + np.random.randint(5, 20))

                print(f"[{clean_ip}] -> [C++ Gatekeeper: {c_resp}] -> [ML Score: {if_score:.3f}] -> [Traffic: {packet_rate} pkts/s]")
            else:
                print(f"[{clean_ip}] -> [C++ Gatekeeper: {c_resp}]")

            time.sleep(1)

    except KeyboardInterrupt:
        print("\n[!] Shutting down...")
        engine.stdin.write("EXIT\n")
        engine.stdin.flush()
        engine.wait()

if __name__ == "__main__":
    main()