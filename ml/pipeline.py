#!/usr/bin/env python3
"""
pipeline.py
End-to-end execution of Step 8:
Runs K-Means & DBSCAN clustering on network packet data,
evaluates silhouette scores, outputs comparative plots and analysis summary.
"""

import os
import sys
import json
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.cluster import KMeans, DBSCAN
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import silhouette_score
from sklearn.decomposition import PCA


def run_full_ml_pipeline(csv_path="ml/data/trimed_set.csv", output_dir="ml/data/outputs"):
    os.makedirs(output_dir, exist_ok=True)
    print("=" * 70)
    print(" [Step 8] MACHINE LEARNING ATTACK DETECTION PIPELINE")
    print(f" Dataset: {csv_path}")
    print("=" * 70)

    # 1. Load Data
    data = pd.read_csv(csv_path)
    total_packets = len(data)
    print(f"[*] Total captured packets: {total_packets}")

    # 2. Extract TCP Header features from Info column
    info_features = data["Info"].str.extract(
        r"(\w+)\s*=\s*(\d+)\s*(\w+)?\s*=\s*(\d+)?\s*(\w+)?\s*=\s*(\d+)?"
    )
    info_features.columns = ["Info_" + str(col) for col in info_features.columns]
    data = pd.concat([data, info_features], axis=1)

    # Drop non-numeric and Wireshark metadata columns
    cols_to_drop = ["Time", "No.", "Protocol", "Length", "Info", "Source", "Destination"]
    existing_cols = [c for c in cols_to_drop if c in data.columns]
    data.drop(existing_cols, axis=1, inplace=True)

    for col in ["Info_3", "Info_4", "Info_5"]:
        if col in data.columns:
            data[col] = pd.to_numeric(data[col], errors="coerce")

    numeric_cols = data.select_dtypes(include="number").columns
    if "Info_4" in data.columns:
        data.drop(columns=["Info_4"], inplace=True)
    numeric_cols = numeric_cols.drop("Info_4", errors="ignore")

    # Imputation
    imputer = SimpleImputer(strategy="mean")
    data_imputed = imputer.fit_transform(data[numeric_cols])
    data_imputed = pd.DataFrame(data_imputed, columns=numeric_cols)
    data = pd.concat([data.drop(columns=numeric_cols), data_imputed], axis=1)

    if "Info_0" in data.columns:
        data.drop(columns=["Info_0"], inplace=True)

    feature_cols = [c for c in data.columns if c not in ["Info_1", "Info_2"]]
    X = data[feature_cols].copy()
    print(f"[*] Extracted ML Feature Matrix shape: {X.shape} (Columns: {feature_cols})")

    # -----------------------------
    # 3. Algorithm A: K-Means (k=2)
    # -----------------------------
    kmeans = KMeans(n_clusters=2, random_state=42, n_init=10)
    data["KMeans_Cluster"] = kmeans.fit_predict(X)
    kmeans_sil = silhouette_score(X, data["KMeans_Cluster"])
    kmeans_counts = data["KMeans_Cluster"].value_counts().to_dict()

    # -----------------------------
    # 4. Algorithm B: DBSCAN
    # -----------------------------
    scaler = StandardScaler()
    X_scaled = pd.DataFrame(scaler.fit_transform(X), columns=X.columns)
    dbscan = DBSCAN(eps=0.5, min_samples=5)
    data["DBSCAN_Cluster"] = dbscan.fit_predict(X_scaled)

    dbscan_non_noise = data[data["DBSCAN_Cluster"] != -1]
    dbscan_counts = data["DBSCAN_Cluster"].value_counts().to_dict()
    dbscan_sil = None
    if dbscan_non_noise["DBSCAN_Cluster"].nunique() >= 2:
        dbscan_sil = silhouette_score(
            X_scaled.loc[dbscan_non_noise.index],
            dbscan_non_noise["DBSCAN_Cluster"]
        )

    # -----------------------------
    # 5. Dimensionality Reduction (PCA)
    # -----------------------------
    pca = PCA(n_components=2)
    X_pca = pca.fit_transform(X)

    # -----------------------------
    # 6. Comparative Visualizations
    # -----------------------------
    fig, axes = plt.subplots(1, 2, figsize=(16, 6))

    # K-Means Plot
    sc1 = axes[0].scatter(
        X_pca[:, 0], X_pca[:, 1],
        c=data["KMeans_Cluster"], cmap="viridis", alpha=0.6, edgecolors="none"
    )
    axes[0].set_title(f"K-Means Clustering (k=2)\nSilhouette Score: {kmeans_sil:.4f}", fontsize=13, fontweight="bold")
    axes[0].set_xlabel("Principal Component 1")
    axes[0].set_ylabel("Principal Component 2")
    axes[0].grid(True, linestyle="--", alpha=0.3)
    fig.colorbar(sc1, ax=axes[0], label="Cluster ID")

    # DBSCAN Plot
    sc2 = axes[1].scatter(
        X_pca[:, 0], X_pca[:, 1],
        c=data["DBSCAN_Cluster"], cmap="plasma", alpha=0.6, edgecolors="none"
    )
    db_title = f"DBSCAN Clustering (eps=0.5, min=5)"
    if dbscan_sil is not None:
        db_title += f"\nSilhouette Score: {dbscan_sil:.4f}"
    axes[1].set_title(db_title, fontsize=13, fontweight="bold")
    axes[1].set_xlabel("Principal Component 1")
    axes[1].set_ylabel("Principal Component 2")
    axes[1].grid(True, linestyle="--", alpha=0.3)
    fig.colorbar(sc2, ax=axes[1], label="Cluster ID (-1: Noise)")

    plt.tight_layout()
    comparison_plot = os.path.join(output_dir, "clustering_comparison.png")
    plt.savefig(comparison_plot, dpi=180)
    plt.close()

    # -----------------------------
    # 7. Generate Summary Report
    # -----------------------------
    report = {
        "dataset_rows": total_packets,
        "features": feature_cols,
        "kmeans": {
            "n_clusters": 2,
            "silhouette_score": round(float(kmeans_sil), 4),
            "cluster_distribution": {str(k): int(v) for k, v in kmeans_counts.items()}
        },
        "dbscan": {
            "eps": 0.5,
            "min_samples": 5,
            "silhouette_score": round(float(dbscan_sil), 4) if dbscan_sil is not None else None,
            "cluster_distribution": {str(k): int(v) for k, v in dbscan_counts.items()}
        },
        "visualizations": {
            "comparison_plot": comparison_plot
        }
    }

    report_path = os.path.join(output_dir, "ml_evaluation_report.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print("\n" + "=" * 70)
    print(" [✓] PIPELINE EXECUTION SUMMARY")
    print("=" * 70)
    print(f" • K-Means Silhouette Score : {kmeans_sil:.4f}")
    print(f" • K-Means Clusters         : {kmeans_counts}")
    print(f" • DBSCAN Silhouette Score  : {f'{dbscan_sil:.4f}' if dbscan_sil else 'N/A'}")
    print(f" • DBSCAN Clusters          : {dbscan_counts}")
    print(f" • Comparative Plot Saved   : {comparison_plot}")
    print(f" • Metrics JSON Report Saved: {report_path}")
    print("=" * 70)


if __name__ == "__main__":
    csv_file = sys.argv[1] if len(sys.argv) > 1 else "ml/data/trimed_set.csv"
    run_full_ml_pipeline(csv_file)
