# HOW TO RUN — Improved ML Pipeline (Project B37 v2)

## Overview

This document explains how to use, retrain, and evaluate the improved K-Means detection model (v2) for Project B37's AI-Based Attack Detection system.

> **Important:** The improved model (`kmeans_model_v2.joblib`) is stored separately from the production model. The production model at `ml/data/outputs/kmeans_model.joblib` is **unchanged**.

---

## Directory Structure

```
MTG/
├── ml/
│   ├── train_kmeans.py               # Original training script (unchanged)
│   ├── train_kmeans_improved.py      # NEW: Improved training script (v2)
│   ├── attack_detector.py            # Live detector (unchanged)
│   ├── pipeline.py                   # Original pipeline (unchanged)
│   ├── audit/
│   │   ├── audit_findings.json       # Machine-readable audit results
│   │   └── audit_report.md           # Human-readable audit report
│   ├── data/
│   │   ├── trimed_set.csv            # Original dataset (unchanged)
│   │   └── improved/
│   │       ├── training_dataset.csv  # 9,600 rows (session-based)
│   │       ├── validation_dataset.csv # 1,500 rows (unseen sessions)
│   │       ├── test_dataset.csv      # 1,500 rows (held-out sessions)
│   │       ├── full_dataset.csv      # 12,600 rows combined
│   │       ├── dataset_stats.json    # Dataset statistics
│   │       └── generate_dataset.py  # Dataset generation script
│   └── data/outputs/
│       ├── kmeans_model.joblib       # Production model (DO NOT MODIFY)
│       ├── imputer.joblib            # Production imputer (DO NOT MODIFY)
│       ├── kmeans_model_BACKUP.joblib # Safety backup
│       └── improved/
│           ├── kmeans_model_v2.joblib  # NEW improved model
│           ├── scaler_v2.joblib        # StandardScaler (train-only fitted)
│           ├── imputer_v2.joblib       # Imputer (train-only fitted)
│           ├── model_metadata_v2.json  # Full model metadata + metrics
│           ├── evaluation_v2.json      # Evaluation results
│           ├── confusion_matrix_old.png
│           ├── confusion_matrix_new.png
│           ├── feature_distribution.png
│           ├── metrics_comparison.png
│           ├── cluster_pca_v2.png
│           ├── cv_scores.png
│           └── feature_importance.png
└── Project_B37_ML_Improvement_Report.pdf
```

---

## 1. Retrain the Improved Model

```bash
cd /home/team36/MTG
python3 ml/train_kmeans_improved.py
```

This will:
1. Load session-based train/val/test splits from `ml/data/improved/`
2. Fit `SimpleImputer` and `StandardScaler` **only** on training data
3. Run **5-fold cross-validation** on training set
4. Train final `KMeans(k=2, n_init=20)` on full training set
5. Evaluate on validation set (unseen sessions) and test set (held-out sessions)
6. Save all artefacts to `ml/data/outputs/improved/`
7. Generate 7 comparison plots

**Expected output (approximate):**
```
Test Accuracy : 0.9507
Test F1-Score : 0.9498
Test Precision: 0.9044
Test Recall   : 1.0000
Test FPR      : 0.0925
Test FNR      : 0.0000
5-Fold Sil    : 0.5210 ± 0.0105
```

---

## 2. Regenerate the Improved Dataset

If you want to regenerate the synthetic training dataset from scratch:

```bash
cd /home/team36/MTG
python3 ml/data/improved/generate_dataset.py
```

The generator creates session-based splits with zero leakage between splits. All generated samples are labelled `is_synthetic=True`.

**Session assignments:**
- **Training:** Normal_A/B/C/D + Attack_A/B/C/D (low-rate, high-rate, large-window, variable-payload)
- **Validation:** Normal_E (mix of small+large HTTP) + Attack_E (stealth low-rate SYN flood)
- **Test:** Normal_F (large HTTP + bursty) + Attack_F (high-rate + variable window)

---

## 3. Feature Set (v2)

The improved model uses **5 PCAP-compatible features**:

| Feature | Description | Source |
|---------|-------------|--------|
| `Info_3` | TCP Window Size | tshark / PCAP |
| `Info_5` | TCP Payload Length | tshark / PCAP |
| `pkt_len` | Wire frame length (bytes) | tshark / PCAP |
| `win_to_len_ratio` | `Info_3 / max(Info_5, 1)` | Computed |
| `is_min_window` | `1` if `Info_3 < 100` else `0` | Computed |

> **Note:** The dataset also contains Prometheus features (`net_bytes_rate`, `net_packets_rate`, `cpu_rate`) for reference, but these are **not used** by the offline PCAP-based model. They are relevant for future unified model development.

---

## 4. Switching the Live Detector to v2

> **Warning:** The live detector (`attack_detector.py`) uses a different feature space (Prometheus metrics) for inference. Swapping the saved model path affects only the warm-start centroid reference, not live inference accuracy.

To point the reference to the v2 model, edit `attack_detector.py`:

```python
# Around line 100-115, change:
SAVED_MODEL = "ml/data/outputs/kmeans_model.joblib"
# To:
SAVED_MODEL = "ml/data/outputs/improved/kmeans_model_v2.joblib"
```

For a true improvement to live detection, the Prometheus-space training should be updated using features compatible with both PCAP and Prometheus extraction (see Finding F6 in the audit report).

---

## 5. Rolling Back to Production Model

The original production model is backed up. To restore:

```bash
cp /home/team36/MTG/ml/data/outputs/kmeans_model_BACKUP.joblib \
   /home/team36/MTG/ml/data/outputs/kmeans_model.joblib

cp /home/team36/MTG/ml/data/outputs/imputer_BACKUP.joblib \
   /home/team36/MTG/ml/data/outputs/imputer.joblib
```

---

## 6. Viewing Evaluation Results

```bash
# Full metrics JSON
cat /home/team36/MTG/ml/data/outputs/improved/evaluation_v2.json | python3 -m json.tool

# Model metadata
cat /home/team36/MTG/ml/data/outputs/improved/model_metadata_v2.json | python3 -m json.tool

# Audit findings
cat /home/team36/MTG/ml/audit/audit_findings.json | python3 -m json.tool
```

---

## 7. What Was NOT Changed

The following files are **completely unchanged**:
- `Jenkinsfile` — CI/CD pipeline
- `scripts/migrate_pod.sh` — container migration script
- `scripts/migration_control.sh` — migration controller
- `k8s/` — Kubernetes manifests
- `dashboard/app.py` — Flask web dashboard
- `ml/attack_detector.py` — live Prometheus-based detector
- `ml/pipeline.py` — original evaluation pipeline
- `ml/train_kmeans.py` — original training script
- `ml/data/outputs/kmeans_model.joblib` — production model
- `ml/data/outputs/imputer.joblib` — production imputer
- MicroK8s cluster configuration

---

## 8. Requirements

All required Python packages are pre-installed:

```
scikit-learn>=1.0
numpy>=1.21
pandas>=1.3
matplotlib>=3.4
seaborn>=0.11
joblib>=1.0
reportlab>=3.6
```

Verify with:
```bash
python3 -c "import sklearn, numpy, pandas, matplotlib, seaborn, joblib, reportlab; print('All OK')"
```
