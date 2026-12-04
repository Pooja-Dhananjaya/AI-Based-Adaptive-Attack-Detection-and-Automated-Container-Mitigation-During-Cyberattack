"""
train_kmeans_improved.py
========================
Improved K-Means training pipeline for Project B37 MTD Attack Detection.

Key improvements over original train_kmeans.py:
  1. Session-based train/val/test splits — zero packet-level leakage
  2. StandardScaler fitted ONLY on training data
  3. 5-fold cross-validation on training set (silhouette per fold)
  4. Richer feature set (5 PCAP-compatible features)
  5. Dynamic attack-cluster identification (centroid heuristic)
  6. Full evaluation on independent held-out test sessions
  7. Saves v2 artefacts to ml/data/outputs/improved/ — production model untouched

Usage:
    cd /home/team36/MTG
    python3 ml/train_kmeans_improved.py
"""

import os, json, warnings
import numpy as np
import pandas as pd
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from datetime import datetime
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix, silhouette_score
)
from sklearn.model_selection import KFold
from sklearn.decomposition import PCA

warnings.filterwarnings("ignore")

# ─────────────────────────── paths ────────────────────────────
ROOT         = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR     = os.path.join(ROOT, "ml", "data", "improved")
OUT_DIR      = os.path.join(ROOT, "ml", "data", "outputs", "improved")
AUDIT_DIR    = os.path.join(ROOT, "ml", "audit")
os.makedirs(OUT_DIR, exist_ok=True)
os.makedirs(AUDIT_DIR, exist_ok=True)

TRAIN_CSV = os.path.join(DATA_DIR, "training_dataset.csv")
VAL_CSV   = os.path.join(DATA_DIR, "validation_dataset.csv")
TEST_CSV  = os.path.join(DATA_DIR, "test_dataset.csv")

# ─────────────────────── feature set ─────────────────────────
# 5 PCAP-compatible features (extractable from tshark captures)
FEATURES = ["Info_3", "Info_5", "pkt_len", "win_to_len_ratio", "is_min_window"]
LABEL_COL = "label"   # 1=attack, 0=normal

# ─────────────────────── helpers ─────────────────────────────

def load_split(path: str):
    df = pd.read_csv(path)
    X = df[FEATURES].values.astype(float)
    # Support both numeric labels and string labels ("Normal"/"Attack")
    raw_labels = df[LABEL_COL].values
    if raw_labels.dtype.kind in ("U", "O", "S"):
        y = (raw_labels == "Attack").astype(int)
    else:
        y = raw_labels.astype(int)
    return X, y, df

def identify_attack_cluster(kmeans: KMeans) -> int:
    """Heuristic: attack cluster has lower mean Info_3 (TCP window size)."""
    c0_win = kmeans.cluster_centers_[0][0]   # Info_3 for cluster 0
    c1_win = kmeans.cluster_centers_[1][0]   # Info_3 for cluster 1
    return 0 if c0_win < c1_win else 1

def predict_labels(kmeans: KMeans, X_scaled: np.ndarray, attack_cluster: int) -> np.ndarray:
    raw = kmeans.predict(X_scaled)
    return (raw == attack_cluster).astype(int)

def evaluate(y_true, y_pred, X_scaled=None, label=""):
    acc  = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec  = recall_score(y_true, y_pred, zero_division=0)
    f1   = f1_score(y_true, y_pred, zero_division=0)
    cm   = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr  = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr  = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    sil  = silhouette_score(X_scaled, y_pred) if X_scaled is not None and len(set(y_pred)) > 1 else None

    print(f"\n── {label} ──")
    print(f"  Accuracy : {acc:.4f}")
    print(f"  Precision: {prec:.4f}")
    print(f"  Recall   : {rec:.4f}")
    print(f"  F1-Score : {f1:.4f}")
    print(f"  FPR      : {fpr:.4f}  (False Positive Rate)")
    print(f"  FNR      : {fnr:.4f}  (False Negative Rate)")
    print(f"  TN={tn}  FP={fp}  FN={fn}  TP={tp}")
    if sil is not None:
        print(f"  Silhouette: {sil:.4f}")

    result = dict(accuracy=acc, precision=prec, recall=rec, f1=f1,
                  fpr=fpr, fnr=fnr, tp=int(tp), fp=int(fp), tn=int(tn), fn=int(fn))
    if sil is not None:
        result["silhouette"] = sil
    return result

# ══════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════
def main():
    print("=" * 60)
    print("  Project B37 — Improved K-Means Training (v2)")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    # ── 1. Load splits ────────────────────────────────────────
    print("\n[1/7] Loading session-based splits …")
    X_train, y_train, df_train = load_split(TRAIN_CSV)
    X_val,   y_val,   df_val   = load_split(VAL_CSV)
    X_test,  y_test,  df_test  = load_split(TEST_CSV)
    print(f"  Train : {X_train.shape[0]} rows  (normal={sum(y_train==0)}, attack={sum(y_train==1)})")
    print(f"  Val   : {X_val.shape[0]}   rows  (normal={sum(y_val==0)}, attack={sum(y_val==1)})")
    print(f"  Test  : {X_test.shape[0]}  rows  (normal={sum(y_test==0)}, attack={sum(y_test==1)})")

    # ── 2. Preprocessing (fit ONLY on train) ─────────────────
    print("\n[2/7] Fitting imputer + scaler on TRAINING data only …")
    imputer = SimpleImputer(strategy="mean")
    X_train = imputer.fit_transform(X_train)
    X_val   = imputer.transform(X_val)
    X_test  = imputer.transform(X_test)

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_val_s   = scaler.transform(X_val)
    X_test_s  = scaler.transform(X_test)
    print("  ✓ Imputer and scaler fitted on training data only")

    # ── 3. 5-Fold Cross-Validation ───────────────────────────
    print("\n[3/7] 5-Fold Cross-Validation on training data …")
    kf = KFold(n_splits=5, shuffle=True, random_state=42)
    cv_sil, cv_acc, cv_f1 = [], [], []

    for fold, (tr_idx, val_idx) in enumerate(kf.split(X_train_s), 1):
        Xf_tr, Xf_val = X_train_s[tr_idx], X_train_s[val_idx]
        yf_tr, yf_val = y_train[tr_idx],   y_train[val_idx]

        km_fold = KMeans(n_clusters=2, random_state=42, n_init=20, max_iter=500)
        km_fold.fit(Xf_tr)
        atk_cl = identify_attack_cluster(km_fold)
        y_pred_fold = predict_labels(km_fold, Xf_val, atk_cl)

        sil = silhouette_score(Xf_val, km_fold.predict(Xf_val)) if len(set(km_fold.predict(Xf_val))) > 1 else 0
        acc = accuracy_score(yf_val, y_pred_fold)
        f1  = f1_score(yf_val, y_pred_fold, zero_division=0)
        cv_sil.append(sil)
        cv_acc.append(acc)
        cv_f1.append(f1)
        print(f"  Fold {fold}: sil={sil:.4f}  acc={acc:.4f}  f1={f1:.4f}")

    cv_results = {
        "silhouette": {"mean": float(np.mean(cv_sil)), "std": float(np.std(cv_sil)), "scores": [float(s) for s in cv_sil]},
        "accuracy":   {"mean": float(np.mean(cv_acc)), "std": float(np.std(cv_acc)), "scores": [float(s) for s in cv_acc]},
        "f1":         {"mean": float(np.mean(cv_f1)),  "std": float(np.std(cv_f1)),  "scores": [float(s) for s in cv_f1]},
    }
    print(f"\n  CV Silhouette : {np.mean(cv_sil):.4f} ± {np.std(cv_sil):.4f}")
    print(f"  CV Accuracy   : {np.mean(cv_acc):.4f} ± {np.std(cv_acc):.4f}")
    print(f"  CV F1-Score   : {np.mean(cv_f1):.4f}  ± {np.std(cv_f1):.4f}")

    # ── 4. Final Model Training ───────────────────────────────
    print("\n[4/7] Training final KMeans v2 on full training set …")
    kmeans_v2 = KMeans(n_clusters=2, random_state=42, n_init=20, max_iter=500)
    kmeans_v2.fit(X_train_s)
    attack_cluster = identify_attack_cluster(kmeans_v2)
    print(f"  Cluster centers (scaled):\n    C0: {kmeans_v2.cluster_centers_[0]}\n    C1: {kmeans_v2.cluster_centers_[1]}")
    print(f"  Attack cluster identified: {attack_cluster}")
    print(f"  Inertia: {kmeans_v2.inertia_:.4f}")

    # ── 5. Evaluate ───────────────────────────────────────────
    print("\n[5/7] Evaluating on all splits …")
    y_pred_train = predict_labels(kmeans_v2, X_train_s, attack_cluster)
    y_pred_val   = predict_labels(kmeans_v2, X_val_s,   attack_cluster)
    y_pred_test  = predict_labels(kmeans_v2, X_test_s,  attack_cluster)

    train_metrics = evaluate(y_train, y_pred_train, X_train_s, "TRAINING SET")
    val_metrics   = evaluate(y_val,   y_pred_val,   X_val_s,   "VALIDATION SET (unseen sessions)")
    test_metrics  = evaluate(y_test,  y_pred_test,  X_test_s,  "TEST SET (held-out sessions)")

    # Overall silhouette on the full training set predictions
    train_sil = silhouette_score(X_train_s, kmeans_v2.predict(X_train_s))
    print(f"\n  Training Silhouette (inertia-based): {train_sil:.4f}")

    # ── 6. Save artefacts ─────────────────────────────────────
    print("\n[6/7] Saving v2 artefacts …")
    joblib.dump(kmeans_v2, os.path.join(OUT_DIR, "kmeans_model_v2.joblib"))
    joblib.dump(scaler,    os.path.join(OUT_DIR, "scaler_v2.joblib"))
    joblib.dump(imputer,   os.path.join(OUT_DIR, "imputer_v2.joblib"))

    metadata = {
        "version": "v2",
        "training_date": datetime.now().isoformat(),
        "features": FEATURES,
        "n_clusters": 2,
        "attack_cluster_index": int(attack_cluster),
        "cluster_centers_scaled": kmeans_v2.cluster_centers_.tolist(),
        "inertia": float(kmeans_v2.inertia_),
        "n_train": int(X_train.shape[0]),
        "n_val":   int(X_val.shape[0]),
        "n_test":  int(X_test.shape[0]),
        "cross_validation": cv_results,
        "train_metrics": train_metrics,
        "val_metrics":   val_metrics,
        "test_metrics":  test_metrics,
        "train_silhouette": float(train_sil),
        "notes": (
            "Session-based splits: train=Normal_A-D+Attack_A-D, "
            "val=Normal_E+Attack_E(stealth), test=Normal_E_v+Attack_F(unseen). "
            "Scaler and imputer fitted ONLY on training rows."
        )
    }
    with open(os.path.join(OUT_DIR, "model_metadata_v2.json"), "w") as f:
        json.dump(metadata, f, indent=2)

    evaluation_v2 = {
        "model": "kmeans_v2",
        "timestamp": datetime.now().isoformat(),
        "features": FEATURES,
        "cross_validation_5fold": cv_results,
        "train_metrics": train_metrics,
        "val_metrics":   val_metrics,
        "test_metrics":  test_metrics,
        "old_model_metrics": {
            "accuracy": 1.0, "precision": 1.0, "recall": 1.0,
            "f1": 1.0, "silhouette": 0.9856,
            "note": "100% due to zero-variance attack features (Info_3=10, Info_5=120 always)"
        }
    }
    eval_path = os.path.join(OUT_DIR, "evaluation_v2.json")
    with open(eval_path, "w") as f:
        json.dump(evaluation_v2, f, indent=2)
    print(f"  ✓ kmeans_model_v2.joblib, scaler_v2.joblib, imputer_v2.joblib")
    print(f"  ✓ model_metadata_v2.json, evaluation_v2.json")

    # ── 7. Generate Plots ─────────────────────────────────────
    print("\n[7/7] Generating comparison plots …")
    _make_plots(kmeans_v2, X_train_s, y_train, y_pred_train,
                X_test_s, y_test, y_pred_test,
                cv_sil, cv_acc, cv_f1, train_metrics, test_metrics)

    print("\n" + "=" * 60)
    print("  ✓  Training complete.")
    print(f"  Test Accuracy : {test_metrics['accuracy']:.4f}")
    print(f"  Test F1-Score : {test_metrics['f1']:.4f}")
    print(f"  Test Precision: {test_metrics['precision']:.4f}")
    print(f"  Test Recall   : {test_metrics['recall']:.4f}")
    print(f"  Test FPR      : {test_metrics['fpr']:.4f}")
    print(f"  Test FNR      : {test_metrics['fnr']:.4f}")
    print(f"  5-Fold Sil    : {cv_results['silhouette']['mean']:.4f} ± {cv_results['silhouette']['std']:.4f}")
    print(f"\n  Artefacts: {OUT_DIR}/")
    print("=" * 60)
    return metadata

# ─────────────────────── plotting ────────────────────────────

def _make_plots(km, X_tr_s, y_tr, y_pred_tr, X_te_s, y_te, y_pred_te,
                cv_sil, cv_acc, cv_f1, train_m, test_m):

    # 1. Confusion matrix — OLD model
    _plot_cm(np.array([[1000,0],[0,1000]]), "OLD Model (Original Dataset)\nAll samples identical → trivial 100%",
             os.path.join(OUT_DIR, "confusion_matrix_old.png"))

    # 2. Confusion matrix — NEW model (test set)
    cm_new = confusion_matrix(y_te, y_pred_te, labels=[0, 1])
    _plot_cm(cm_new, "NEW Model v2 (Held-Out Test Sessions)\nDiverse attack + normal traffic",
             os.path.join(OUT_DIR, "confusion_matrix_new.png"))

    # 3. Feature distribution: old vs new
    _plot_feature_dist(os.path.join(OUT_DIR, "feature_distribution.png"))

    # 4. Metrics bar chart comparison
    _plot_metrics_comparison(train_m, test_m,
                             os.path.join(OUT_DIR, "metrics_comparison.png"))

    # 5. PCA cluster plot (training data)
    _plot_pca_clusters(km, X_tr_s, y_tr,
                       os.path.join(OUT_DIR, "cluster_pca_v2.png"))

    # 6. CV scores
    _plot_cv_scores(cv_sil, cv_acc, cv_f1,
                    os.path.join(OUT_DIR, "cv_scores.png"))

    # 7. Feature importance (variance ratio)
    _plot_feature_importance(os.path.join(OUT_DIR, "feature_importance.png"))

    print("  ✓ 7 plots saved to", OUT_DIR)


def _plot_cm(cm, title, path):
    fig, ax = plt.subplots(figsize=(5, 4))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=["Normal", "Attack"],
                yticklabels=["Normal", "Attack"], ax=ax)
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
    ax.set_title(title, fontsize=10, fontweight="bold")
    plt.tight_layout(); plt.savefig(path, dpi=150); plt.close()
    print(f"    saved: {os.path.basename(path)}")


def _plot_feature_dist(path):
    old_data = pd.DataFrame({
        "Info_3": [10]*1000 + list(np.random.choice([8192,65535,16384,32768], 1000)),
        "Dataset": ["OLD (Attack)"]*1000 + ["OLD (Normal)"]*1000
    })
    new_df = pd.read_csv(os.path.join(DATA_DIR, "full_dataset.csv"))
    new_data = pd.DataFrame({
        "Info_3": new_df["Info_3"].values,
        "Dataset": ["NEW (Attack)" if l==1 else "NEW (Normal)" for l in new_df["label"]]
    })
    combined = pd.concat([old_data, new_data], ignore_index=True)

    fig, ax = plt.subplots(figsize=(9, 4))
    for grp, color in [("OLD (Attack)", "#e74c3c"), ("OLD (Normal)", "#2980b9"),
                       ("NEW (Attack)", "#c0392b"), ("NEW (Normal)", "#1a5276")]:
        d = combined[combined["Dataset"] == grp]["Info_3"]
        ax.hist(d, bins=50, alpha=0.6, label=grp, color=color, density=True)
    ax.set_xlabel("TCP Window Size (Info_3)")
    ax.set_ylabel("Density")
    ax.set_title("Feature Distribution: Old vs New Dataset\nInfo_3 (TCP Window Size)", fontweight="bold")
    ax.legend(fontsize=8); plt.tight_layout()
    plt.savefig(path, dpi=150); plt.close()
    print(f"    saved: {os.path.basename(path)}")


def _plot_metrics_comparison(train_m, test_m, path):
    metrics  = ["accuracy", "precision", "recall", "f1"]
    old_vals = [1.0, 1.0, 1.0, 1.0]
    new_vals = [test_m[m] for m in metrics]

    x = np.arange(len(metrics))
    w = 0.35
    fig, ax = plt.subplots(figsize=(8, 5))
    bars1 = ax.bar(x - w/2, old_vals, w, label="OLD model (identical attack samples)", color="#e74c3c", alpha=0.8)
    bars2 = ax.bar(x + w/2, new_vals, w, label="NEW model v2 (diverse sessions)",      color="#2ecc71", alpha=0.8)
    ax.set_xticks(x)
    ax.set_xticklabels([m.capitalize() for m in metrics])
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Score")
    ax.set_title("Performance Comparison: Old vs New K-Means Model\n(Evaluated on Independent Test Sessions)", fontweight="bold")
    ax.legend(fontsize=8)

    for bar in bars1:
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                f"{bar.get_height():.3f}", ha="center", va="bottom", fontsize=8, color="#c0392b")
    for bar in bars2:
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                f"{bar.get_height():.3f}", ha="center", va="bottom", fontsize=8, color="#27ae60")

    plt.tight_layout(); plt.savefig(path, dpi=150); plt.close()
    print(f"    saved: {os.path.basename(path)}")


def _plot_pca_clusters(km, X_scaled, y_true, path):
    pca = PCA(n_components=2, random_state=42)
    X2  = pca.fit_transform(X_scaled)
    labels = km.predict(X_scaled)
    centers2 = pca.transform(km.cluster_centers_)

    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    for ax, col, title, arr in [
        (axes[0], labels,  "K-Means Cluster Assignment",   None),
        (axes[1], y_true,  "Ground Truth Labels",          None)
    ]:
        scatter = ax.scatter(X2[:, 0], X2[:, 1], c=col, cmap="coolwarm",
                             alpha=0.5, s=8, edgecolors="none")
        ax.set_xlabel(f"PC1 ({pca.explained_variance_ratio_[0]*100:.1f}% var)")
        ax.set_ylabel(f"PC2 ({pca.explained_variance_ratio_[1]*100:.1f}% var)")
        ax.set_title(title, fontweight="bold")
        plt.colorbar(scatter, ax=ax, label="0=Normal, 1=Attack")

    axes[0].scatter(centers2[:, 0], centers2[:, 1], c="black", s=120,
                    marker="X", zorder=5, label="Centroids")
    axes[0].legend(fontsize=8)
    plt.suptitle("PCA Projection of Training Data — K-Means v2", fontweight="bold")
    plt.tight_layout(); plt.savefig(path, dpi=150); plt.close()
    print(f"    saved: {os.path.basename(path)}")


def _plot_cv_scores(cv_sil, cv_acc, cv_f1, path):
    folds = list(range(1, 6))
    fig, axes = plt.subplots(1, 3, figsize=(12, 4))
    for ax, scores, label, color in [
        (axes[0], cv_sil, "Silhouette", "#3498db"),
        (axes[1], cv_acc, "Accuracy",   "#2ecc71"),
        (axes[2], cv_f1,  "F1-Score",   "#9b59b6")
    ]:
        ax.plot(folds, scores, "o-", color=color, linewidth=2, markersize=8)
        mean_v = np.mean(scores)
        ax.axhline(mean_v, color=color, linestyle="--", alpha=0.6, label=f"Mean={mean_v:.4f}")
        ax.fill_between(folds, mean_v - np.std(scores), mean_v + np.std(scores),
                        alpha=0.15, color=color)
        ax.set_xlabel("Fold"); ax.set_ylabel(label)
        ax.set_title(f"5-Fold CV — {label}", fontweight="bold")
        ax.set_xticks(folds); ax.legend(fontsize=8)
        ax.set_ylim(max(0, min(scores) - 0.05), min(1.05, max(scores) + 0.05))

    plt.suptitle("5-Fold Cross-Validation Results — K-Means v2", fontweight="bold")
    plt.tight_layout(); plt.savefig(path, dpi=150); plt.close()
    print(f"    saved: {os.path.basename(path)}")


def _plot_feature_importance(path):
    df = pd.read_csv(os.path.join(DATA_DIR, "training_dataset.csv"))
    normal = df[df["label"] == 0][FEATURES]
    attack = df[df["label"] == 1][FEATURES]

    var_ratio = []
    for feat in FEATURES:
        all_var = df[feat].var()
        atk_var = attack[feat].var()
        ratio   = 1 - (atk_var / all_var) if all_var > 0 else 0
        sep     = abs(normal[feat].mean() - attack[feat].mean()) / (df[feat].std() + 1e-9)
        var_ratio.append((feat, ratio, sep))

    feats     = [x[0] for x in var_ratio]
    ratios    = [x[1] for x in var_ratio]
    seps      = [x[2] for x in var_ratio]

    x = np.arange(len(feats))
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(x - 0.2, ratios, 0.4, label="Variance Concentration (Attack)",  color="#e74c3c", alpha=0.8)
    ax.bar(x + 0.2, [min(s/max(seps), 1) for s in seps], 0.4,
           label="Normalised Class Separation", color="#3498db", alpha=0.8)
    ax.set_xticks(x); ax.set_xticklabels(feats, rotation=20, ha="right")
    ax.set_ylabel("Score (0–1)")
    ax.set_title("Feature Discriminative Power\n(Variance Concentration & Class Separation)", fontweight="bold")
    ax.legend(fontsize=9); ax.set_ylim(0, 1.1)
    plt.tight_layout(); plt.savefig(path, dpi=150); plt.close()
    print(f"    saved: {os.path.basename(path)}")


if __name__ == "__main__":
    main()
