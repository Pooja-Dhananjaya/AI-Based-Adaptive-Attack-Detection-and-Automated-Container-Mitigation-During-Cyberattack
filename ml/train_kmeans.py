#!/usr/bin/env python3
"""
train_kmeans.py
Step 8: Machine Learning Attack Detection - K-Means Clustering
Extracts Wireshark 'Info' TCP features, preprocesses data,
applies K-Means (k=2) clustering, calculates Silhouette score,
saves trained model + imputer + metadata, and visualizes clusters using 2D PCA.
"""

import os
import sys
import json
import joblib
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.cluster import KMeans
from sklearn.impute import SimpleImputer
from sklearn.metrics import silhouette_score
from sklearn.decomposition import PCA


def run_kmeans(csv_path="ml/data/trimed_set.csv", output_plot="ml/data/outputs/cluster_kmeans.png"):
    print("=" * 60)
    print(" [Step 8] K-Means Clustering Analysis Pipeline")
    print(f" Dataset: {csv_path}")
    print("=" * 60)

    if not os.path.exists(csv_path):
        print(f"[x] Error: Dataset '{csv_path}' not found.")
        print("    Run 'python3 ml/generate_sample_dataset.py' or provide output.pcap.")
        sys.exit(1)

    output_dir = os.path.dirname(output_plot) or "ml/data/outputs"
    os.makedirs(output_dir, exist_ok=True)

    # 1. Read the CSV file
    data = pd.read_csv(csv_path)
    print(f"[*] Loaded {len(data)} rows.")

    # 2. Convert 'Info' column to separate features using regex matching project spec
    info_features = data["Info"].str.extract(
        r"(\w+)\s*=\s*(\d+)\s*(\w+)?\s*=\s*(\d+)?\s*(\w+)?\s*=\s*(\d+)?"
    )
    info_features.columns = ["Info_" + str(col) for col in info_features.columns]
    data = pd.concat([data, info_features], axis=1)

    # 3. Drop non-numeric and unnecessary columns
    cols_to_drop = ["Time", "No.", "Protocol", "Length", "Info", "Source", "Destination"]
    existing_cols_to_drop = [c for c in cols_to_drop if c in data.columns]
    data.drop(existing_cols_to_drop, axis=1, inplace=True)

    # 4. Convert 'Info_3', 'Info_4', and 'Info_5' columns to numeric
    for col in ["Info_3", "Info_4", "Info_5"]:
        if col in data.columns:
            data[col] = pd.to_numeric(data[col], errors="coerce")

    # 5. Select only numeric columns & drop Info_4 as specified
    numeric_cols = data.select_dtypes(include="number").columns
    if "Info_4" in data.columns:
        data.drop(columns=["Info_4"], inplace=True)
    numeric_cols = numeric_cols.drop("Info_4", errors="ignore")

    # 6. Handle missing values with SimpleImputer (mean strategy)
    imputer = SimpleImputer(strategy="mean")
    data_imputed = imputer.fit_transform(data[numeric_cols])
    data_imputed = pd.DataFrame(data_imputed, columns=numeric_cols)

    # 7. Combine imputed numeric columns with remaining columns
    data = pd.concat([data.drop(columns=numeric_cols), data_imputed], axis=1)

    # 8. Drop 'Info_0' column
    if "Info_0" in data.columns:
        data.drop(columns=["Info_0"], inplace=True)

    # 9. Apply K-means clustering (k=2)
    feature_matrix = data.drop(["Info_1", "Info_2"], axis=1, errors="ignore")
    feature_names = list(feature_matrix.columns)
    print(f"[*] Features used for clustering: {feature_names}")

    kmeans = KMeans(n_clusters=2, random_state=42, n_init=10)
    data["Cluster"] = kmeans.fit_predict(feature_matrix)

    # Dynamic Cluster Interpretation:
    # Instead of assuming cluster 0 is normal and cluster 1 is attack,
    # evaluate cluster centroid norms / characteristics:
    centroids = kmeans.cluster_centers_
    centroid_scores = np.sum(centroids, axis=1)
    attack_cluster_idx = int(np.argmax(centroid_scores))
    normal_cluster_idx = 1 - attack_cluster_idx

    print(f"[*] Centroid Scores: C0={centroid_scores[0]:.2f}, C1={centroid_scores[1]:.2f}")
    print(f"[*] Cluster Interpretation: Cluster {attack_cluster_idx} = ATTACK, Cluster {normal_cluster_idx} = NORMAL")

    # 10. Calculate Silhouette score
    features_for_score = data.drop(["Info_1", "Info_2", "Cluster"], axis=1, errors="ignore")
    sil_score = float(silhouette_score(features_for_score, data["Cluster"]))
    print(f"[+] Silhouette Score: {sil_score:.4f}")

    # Cluster distribution
    cluster_counts = {str(k): int(v) for k, v in data["Cluster"].value_counts().to_dict().items()}
    print(f"[*] Cluster Distribution: {cluster_counts}")

    # 11. Perform 2D PCA for visualization
    pca = PCA(n_components=2)
    data_2d = pca.fit_transform(features_for_score)

    # 12. Plot the clusters
    plt.figure(figsize=(8, 6))
    scatter = plt.scatter(
        data_2d[:, 0], data_2d[:, 1], c=data["Cluster"], cmap="viridis", alpha=0.6, edgecolors="none"
    )
    plt.xlabel("Principal Component 1")
    plt.ylabel("Principal Component 2")
    plt.title(f"K-means Clustering (2D PCA) - Silhouette: {sil_score:.3f}")
    plt.colorbar(scatter, label=f"Cluster (C{attack_cluster_idx}: Attack, C{normal_cluster_idx}: Normal)")
    plt.grid(True, linestyle="--", alpha=0.3)
    plt.tight_layout()
    plt.savefig(output_plot, dpi=150)
    plt.close()

    # 13. Save model artifacts
    model_path = os.path.join(output_dir, "kmeans_model.joblib")
    imputer_path = os.path.join(output_dir, "imputer.joblib")
    meta_path = os.path.join(output_dir, "model_metadata.json")

    joblib.dump(kmeans, model_path)
    joblib.dump(imputer, imputer_path)

    metadata = {
        "features": feature_names,
        "n_clusters": 2,
        "silhouette_score": sil_score,
        "cluster_distribution": cluster_counts,
        "attack_cluster_index": attack_cluster_idx,
        "normal_cluster_index": normal_cluster_idx,
        "centroids": centroids.tolist(),
        "model_file": model_path,
        "imputer_file": imputer_path
    }

    with open(meta_path, "w") as f:
        json.dump(metadata, f, indent=2)

    print(f"[+] Cluster plot saved: {output_plot}")
    print(f"[+] Model saved: {model_path}")
    print(f"[+] Metadata saved: {meta_path}")

    return sil_score, cluster_counts


if __name__ == "__main__":
    csv_file = sys.argv[1] if len(sys.argv) > 1 else "ml/data/trimed_set.csv"
    plot_file = sys.argv[2] if len(sys.argv) > 2 else "ml/data/outputs/cluster_kmeans.png"
    run_kmeans(csv_file, plot_file)
