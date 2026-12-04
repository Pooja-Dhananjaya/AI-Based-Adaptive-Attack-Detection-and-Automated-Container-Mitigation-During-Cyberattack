"""
SYNTHETIC DATA GENERATOR — Project B37 ML Improvement
======================================================
SYNTHETIC DATA — Generated for training diversity. Explicitly labeled.

Purpose: Generate a diverse, realistic synthetic dataset for K-Means attack
detection to replace the severely non-diverse existing dataset where ALL 1000
attack samples had identical features (Info_3=10, Info_5=120).

This dataset reflects real-world SYN flood diversity across multiple attack
intensities, window sizes, payload sizes, and legitimate traffic patterns.
"""

import numpy as np
import pandas as pd
import json
import os
from datetime import datetime

print("=" * 70)
print("SYNTHETIC DATA — Generated for training diversity. Explicitly labeled.")
print("=" * 70)
print()

OUTPUT_DIR = "/home/team36/MTG/ml/data/improved"
os.makedirs(OUTPUT_DIR, exist_ok=True)

GLOBAL_SEED = 42

# ─────────────────────────────────────────────────────────────────────────────
# Helper: generate gaussian-noised values clamped to [lo, hi]
# ─────────────────────────────────────────────────────────────────────────────

def noisy(rng, center, spread, n, lo=None, hi=None, dtype=float):
    vals = rng.normal(center, spread, n)
    if lo is not None:
        vals = np.clip(vals, lo, hi)
    if dtype == int:
        vals = np.round(vals).astype(int)
    return vals

def uniform_int(rng, lo, hi, n):
    return rng.integers(lo, hi + 1, n)

def uniform_float(rng, lo, hi, n):
    return rng.uniform(lo, hi, n)

# ─────────────────────────────────────────────────────────────────────────────
# Session record builder
# ─────────────────────────────────────────────────────────────────────────────

session_counter = [0]

def make_session_id(session_type):
    session_counter[0] += 1
    return f"sess_{session_type}_{session_counter[0]:04d}"

def build_records(n, session_type, label, info3_arr, info5_arr,
                  pkt_len_arr, net_bytes_rate_arr, net_packets_rate_arr,
                  cpu_rate_arr, session_id):
    win_to_len_ratio = info3_arr / np.maximum(info5_arr, 1).astype(float)
    is_min_window = (info3_arr < 100).astype(int)
    return pd.DataFrame({
        "session_id":        [session_id] * n,
        "session_type":      [session_type] * n,
        "label":             [label] * n,
        "is_synthetic":      [True] * n,
        "Info_3":            info3_arr,       # TCP Window Size
        "Info_5":            info5_arr,       # Payload Length
        "pkt_len":           pkt_len_arr,     # Wire packet length
        "win_to_len_ratio":  np.round(win_to_len_ratio, 4),
        "is_min_window":     is_min_window,
        "net_bytes_rate":    np.round(net_bytes_rate_arr, 2),
        "net_packets_rate":  np.round(net_packets_rate_arr, 4),
        "cpu_rate":          np.round(cpu_rate_arr, 6),
    })

# ─────────────────────────────────────────────────────────────────────────────
# NORMAL TRAFFIC GENERATORS
# ─────────────────────────────────────────────────────────────────────────────

def gen_normal_A(n=1500, seed=42):
    """Session A — Idle/Low traffic"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 45000, 8000, n, lo=29200, hi=65535, dtype=int)
    info5  = noisy(rng, 100,   40,   n, lo=50,    hi=200,   dtype=int)
    pkt_len = info5 + rng.integers(14, 54, n)   # IP+TCP overhead
    nbr    = uniform_float(rng, 50, 500, n)
    npr    = uniform_float(rng, 0.5, 5, n)
    cpu    = uniform_float(rng, 0.0001, 0.001, n)
    return build_records(n, "Normal_A", "Normal", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Normal_A"))

def gen_normal_B(n=1800, seed=43):
    """Session B — Normal HTTP"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 48000, 10000, n, lo=29200, hi=65535, dtype=int)
    info5  = noisy(rng, 800,   200,   n, lo=300,   hi=1460,  dtype=int)
    pkt_len = info5 + rng.integers(40, 80, n)
    nbr    = uniform_float(rng, 5000, 50000, n)
    npr    = uniform_float(rng, 5, 50, n)
    cpu    = uniform_float(rng, 0.001, 0.01, n)
    return build_records(n, "Normal_B", "Normal", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Normal_B"))

def gen_normal_C(n=1200, seed=44):
    """Session C — Burst HTTP"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 55000, 7000, n, lo=32768, hi=65535, dtype=int)
    info5  = noisy(rng, 1100,  200,  n, lo=800,   hi=1460,  dtype=int)
    pkt_len = info5 + rng.integers(40, 80, n)
    nbr    = uniform_float(rng, 50000, 200000, n)
    npr    = uniform_float(rng, 50, 200, n)
    cpu    = uniform_float(rng, 0.01, 0.05, n)
    return build_records(n, "Normal_C", "Normal", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Normal_C"))

def gen_normal_D(n=1500, seed=45):
    """Session D — Variable load"""
    rng = np.random.default_rng(seed)
    info3  = uniform_int(rng, 8192, 65535, n)
    info5  = uniform_int(rng, 100,  1460,  n)
    pkt_len = info5 + rng.integers(40, 80, n)
    # burst pattern: mix of idle and active
    is_burst = rng.random(n) > 0.6
    nbr    = np.where(is_burst,
                      uniform_float(rng, 10000, 100000, n),
                      uniform_float(rng, 100,   5000,   n))
    npr    = np.where(is_burst,
                      uniform_float(rng, 10,  150, n),
                      uniform_float(rng, 0.5, 10,  n))
    cpu    = uniform_float(rng, 0.0005, 0.03, n)
    return build_records(n, "Normal_D", "Normal", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Normal_D"))

def gen_normal_E(n=800, seed=46):
    """Session E — Background noise (ACKs, keepalives, PINGs)
       Used for VALIDATION split"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 42000, 9000, n, lo=29200, hi=65535, dtype=int)
    info5  = noisy(rng, 50,    20,   n, lo=20,    hi=100,   dtype=int)
    pkt_len = info5 + rng.integers(14, 40, n)
    nbr    = uniform_float(rng, 20, 300, n)
    npr    = uniform_float(rng, 0.2, 3, n)
    cpu    = uniform_float(rng, 0.00005, 0.0005, n)
    return build_records(n, "Normal_E", "Normal", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Normal_E"))

def gen_normal_E_variant(n=800, seed=99):
    """Session E-variant — fresh noise run, fully held-out for TEST split"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 38000, 11000, n, lo=29200, hi=65535, dtype=int)
    info5  = noisy(rng, 55,    25,    n, lo=20,    hi=100,   dtype=int)
    pkt_len = info5 + rng.integers(14, 40, n)
    nbr    = uniform_float(rng, 15, 350, n)
    npr    = uniform_float(rng, 0.1, 4, n)
    cpu    = uniform_float(rng, 0.00003, 0.0006, n)
    return build_records(n, "Normal_E_variant", "Normal", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Normal_E_variant"))

# ─────────────────────────────────────────────────────────────────────────────
# ATTACK TRAFFIC GENERATORS
# ─────────────────────────────────────────────────────────────────────────────

def gen_attack_A(n=1000, seed=142):
    """Attack A — Low-rate SYN flood"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 32,   15,  n, lo=10, hi=64,  dtype=int)
    info5  = noisy(rng, 120,  5,   n, lo=100, hi=140, dtype=int)
    pkt_len = info5 + rng.integers(20, 40, n)
    nbr    = uniform_float(rng, 10000, 30000, n)
    npr    = uniform_float(rng, 50, 200, n)
    cpu    = uniform_float(rng, 0.005, 0.03, n)
    return build_records(n, "Attack_A", "Attack", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Attack_A"))

def gen_attack_B(n=1000, seed=143):
    """Attack B — High-rate SYN flood"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 10,   2,   n, lo=10, hi=20,   dtype=int)
    info5  = noisy(rng, 120,  3,   n, lo=112, hi=128, dtype=int)
    pkt_len = info5 + rng.integers(20, 40, n)
    nbr    = uniform_float(rng, 500000, 2000000, n)
    npr    = uniform_float(rng, 5000, 15000, n)
    cpu    = uniform_float(rng, 0.3, 0.9, n)
    return build_records(n, "Attack_B", "Attack", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Attack_B"))

def gen_attack_C(n=800, seed=144):
    """Attack C — Large-window SYN flood"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 2048, 1500, n, lo=512, hi=8192, dtype=int)
    info5  = noisy(rng, 135,  15,   n, lo=120, hi=160,  dtype=int)
    pkt_len = info5 + rng.integers(20, 40, n)
    nbr    = uniform_float(rng, 50000, 500000, n)
    npr    = uniform_float(rng, 200, 2000, n)
    cpu    = uniform_float(rng, 0.05, 0.4, n)
    return build_records(n, "Attack_C", "Attack", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Attack_C"))

def gen_attack_D(n=800, seed=145):
    """Attack D — Variable payload SYN flood (SYN probes)"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 20,   8,   n, lo=10, hi=32,  dtype=int)
    info5  = uniform_int(rng, 60, 200, n)
    pkt_len = info5 + rng.integers(20, 40, n)
    nbr    = uniform_float(rng, 20000, 800000, n)
    npr    = uniform_float(rng, 100, 5000, n)
    cpu    = uniform_float(rng, 0.02, 0.5, n)
    return build_records(n, "Attack_D", "Attack", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Attack_D"))

def gen_attack_E(n=700, seed=146):
    """Attack E — Stealth SYN flood (bare SYN, blends with normal)
       Used for VALIDATION split"""
    rng = np.random.default_rng(seed)
    info3  = noisy(rng, 2500, 800, n, lo=1024, hi=4096, dtype=int)
    info5  = noisy(rng, 20,   12,  n, lo=0,    hi=40,   dtype=int)
    pkt_len = info5 + rng.integers(20, 40, n)
    nbr    = uniform_float(rng, 1000, 20000, n)
    npr    = uniform_float(rng, 10, 100, n)
    cpu    = uniform_float(rng, 0.001, 0.05, n)
    return build_records(n, "Attack_E", "Attack", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Attack_E"))

def gen_attack_F(n=700, seed=147):
    """Attack F — Mixed rate flood (burst pattern), held-out for TEST split"""
    rng = np.random.default_rng(seed)
    # alternating burst: 60% high-rate, 40% low-rate
    is_burst = rng.random(n) > 0.4
    info3_burst = noisy(rng, 10,  3,  n, lo=10, hi=30, dtype=int)
    info3_low   = noisy(rng, 40,  12, n, lo=10, hi=64, dtype=int)
    info3  = np.where(is_burst, info3_burst, info3_low).astype(int)
    info5  = noisy(rng, 120, 8, n, lo=100, hi=140, dtype=int)
    pkt_len = info5 + rng.integers(20, 40, n)
    nbr_burst = uniform_float(rng, 300000, 1500000, n)
    nbr_low   = uniform_float(rng, 5000,   50000,   n)
    nbr    = np.where(is_burst, nbr_burst, nbr_low)
    npr_burst = uniform_float(rng, 2000, 10000, n)
    npr_low   = uniform_float(rng, 50,   500,   n)
    npr    = np.where(is_burst, npr_burst, npr_low)
    cpu    = np.where(is_burst,
                      uniform_float(rng, 0.1, 0.8, n),
                      uniform_float(rng, 0.01, 0.1, n))
    return build_records(n, "Attack_F", "Attack", info3, info5, pkt_len,
                         nbr, npr, cpu, make_session_id("Attack_F"))

# ─────────────────────────────────────────────────────────────────────────────
# GENERATE ALL SESSIONS
# ─────────────────────────────────────────────────────────────────────────────

print("Generating normal traffic sessions...")
normal_A = gen_normal_A(1500, seed=42)
normal_B = gen_normal_B(1800, seed=43)
normal_C = gen_normal_C(1200, seed=44)
normal_D = gen_normal_D(1500, seed=45)
normal_E = gen_normal_E(800,  seed=46)         # → Validation
normal_E_var = gen_normal_E_variant(800, seed=99)  # → Test

print("Generating attack traffic sessions...")
attack_A = gen_attack_A(1000, seed=142)
attack_B = gen_attack_B(1000, seed=143)
attack_C = gen_attack_C(800,  seed=144)
attack_D = gen_attack_D(800,  seed=145)
attack_E = gen_attack_E(700,  seed=146)        # → Validation
attack_F = gen_attack_F(700,  seed=147)        # → Test

# ─────────────────────────────────────────────────────────────────────────────
# SESSION-BASED SPLITS
# ─────────────────────────────────────────────────────────────────────────────

train_df = pd.concat([normal_A, normal_B, normal_C, normal_D,
                       attack_A, attack_B, attack_C, attack_D],
                      ignore_index=True)

val_df   = pd.concat([normal_E, attack_E], ignore_index=True)

test_df  = pd.concat([normal_E_var, attack_F], ignore_index=True)

full_df  = pd.concat([train_df, val_df, test_df], ignore_index=True)

# ─────────────────────────────────────────────────────────────────────────────
# SAVE DATASETS
# ─────────────────────────────────────────────────────────────────────────────

train_path = os.path.join(OUTPUT_DIR, "training_dataset.csv")
val_path   = os.path.join(OUTPUT_DIR, "validation_dataset.csv")
test_path  = os.path.join(OUTPUT_DIR, "test_dataset.csv")
full_path  = os.path.join(OUTPUT_DIR, "full_dataset.csv")

train_df.to_csv(train_path, index=False)
val_df.to_csv(val_path,     index=False)
test_df.to_csv(test_path,   index=False)
full_df.to_csv(full_path,   index=False)

print(f"\nSaved: {train_path}  ({len(train_df)} rows)")
print(f"Saved: {val_path}   ({len(val_df)} rows)")
print(f"Saved: {test_path}  ({len(test_df)} rows)")
print(f"Saved: {full_path}  ({len(full_df)} rows)")

# ─────────────────────────────────────────────────────────────────────────────
# STATISTICS
# ─────────────────────────────────────────────────────────────────────────────

def split_stats(df, name):
    counts = df["label"].value_counts().to_dict()
    per_session = df.groupby("session_type").size().to_dict()
    info3_var = df.groupby("label")["Info_3"].agg(["mean","std"]).to_dict()
    info5_var = df.groupby("label")["Info_5"].agg(["mean","std"]).to_dict()
    return {
        "split": name,
        "total_rows": int(len(df)),
        "label_counts": {k: int(v) for k, v in counts.items()},
        "sessions": {k: int(v) for k, v in per_session.items()},
        "Info_3_stats": {
            lbl: {"mean": round(float(info3_var["mean"][lbl]), 2),
                  "std":  round(float(info3_var["std"][lbl]),  2)}
            for lbl in info3_var["mean"]
        },
        "Info_5_stats": {
            lbl: {"mean": round(float(info5_var["mean"][lbl]), 2),
                  "std":  round(float(info5_var["std"][lbl]),  2)}
            for lbl in info5_var["mean"]
        },
    }

stats = {
    "generated_at": datetime.utcnow().isoformat() + "Z",
    "generator": "generate_dataset.py",
    "purpose": (
        "Synthetic diversity dataset for Project B37 K-Means attack detection. "
        "Replaces original dataset where all 1000 attack samples had identical "
        "features (Info_3=10, Info_5=120), causing zero variance and trivial 100% "
        "accuracy. This dataset forces the model to learn GENERAL attack "
        "characteristics rather than memorising a single signature."
    ),
    "is_synthetic": True,
    "notice": "SYNTHETIC DATA — Generated for training diversity. Explicitly labeled.",
    "feature_descriptions": {
        "Info_3": "TCP Window Size (bytes)",
        "Info_5": "TCP Payload / Packet Length (bytes)",
        "pkt_len": "Ethernet frame wire length (bytes)",
        "win_to_len_ratio": "Info_3 / max(Info_5, 1) — key discriminator between attack/normal",
        "is_min_window": "1 if Info_3 < 100 (typical of SYN flood), else 0",
        "net_bytes_rate": "Network throughput in bytes/sec (Prometheus-compatible)",
        "net_packets_rate": "Packet rate packets/sec (Prometheus-compatible)",
        "cpu_rate": "CPU utilisation rate (Prometheus-compatible)",
    },
    "splits": [
        split_stats(train_df, "training"),
        split_stats(val_df,   "validation"),
        split_stats(test_df,  "test"),
        split_stats(full_df,  "full"),
    ],
    "split_methodology": {
        "training":   "Sessions Normal_A,B,C,D + Attack_A,B,C,D — diverse patterns",
        "validation": "Sessions Normal_E + Attack_E (stealth) — unseen session types",
        "test":       "Sessions Normal_E_variant + Attack_F — fully held-out",
        "guarantee":  "No packet from the same session appears in more than one split",
    },
    "normal_session_designs": {
        "Normal_A": "Idle/Low traffic — large windows, small payloads",
        "Normal_B": "Normal HTTP — large windows, medium-to-large payloads",
        "Normal_C": "Burst HTTP — very large windows, large payloads, high throughput",
        "Normal_D": "Variable load — wide window/payload variance, mixed burst",
        "Normal_E": "Background noise (ACKs, keepalives, PINGs) — validation only",
        "Normal_E_variant": "Background noise fresh run — test only (held-out)",
    },
    "attack_session_designs": {
        "Attack_A": "Low-rate SYN flood — small windows (10-64), standard SYN length",
        "Attack_B": "High-rate SYN flood — minimal windows, very high packet rate",
        "Attack_C": "Large-window SYN flood — moderate windows (512-8192), realistic modern flood",
        "Attack_D": "Variable payload SYN flood — SYN probes, diverse lengths (60-200)",
        "Attack_E": "Stealth SYN flood — moderate windows (1024-4096), bare SYN (Len≈0-40) — validation",
        "Attack_F": "Mixed rate flood — alternating burst pattern — test only (held-out)",
    },
    "edge_cases": [
        "Normal E/E-variant: very small packets (Len=20-100) — legitimate PING/ACK",
        "Attack C: elevated window sizes (512-8192) — realistic modern SYN floods",
        "Attack D: variable payload (60-200) — scanning/probe floods",
        "Attack E: stealth mode with moderate window + near-zero payload",
        "Normal D: burst pattern mixed with idle — challenges packet-rate-only detectors",
    ],
}

stats_path = os.path.join(OUTPUT_DIR, "dataset_stats.json")
with open(stats_path, "w") as f:
    json.dump(stats, f, indent=2)
print(f"Saved: {stats_path}")

# ─────────────────────────────────────────────────────────────────────────────
# SUMMARY PRINTOUT
# ─────────────────────────────────────────────────────────────────────────────

print("\n" + "=" * 70)
print("DATASET GENERATION SUMMARY")
print("=" * 70)

for s in stats["splits"]:
    print(f"\n[{s['split'].upper()}]  total={s['total_rows']}")
    for lbl, cnt in s["label_counts"].items():
        print(f"  {lbl:8s}: {cnt:5d} rows")
    print(f"  Info_3 std — Normal: {s['Info_3_stats'].get('Normal',{}).get('std','N/A')}, "
          f"Attack: {s['Info_3_stats'].get('Attack',{}).get('std','N/A')}")
    print(f"  Info_5 std — Normal: {s['Info_5_stats'].get('Normal',{}).get('std','N/A')}, "
          f"Attack: {s['Info_5_stats'].get('Attack',{}).get('std','N/A')}")

print("\n" + "=" * 70)
print("SYNTHETIC DATA — Generated for training diversity. Explicitly labeled.")
print("=" * 70)
