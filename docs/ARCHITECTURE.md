# Technical Architecture: Kubernetes Attack Simulation & ML Anomaly Detection

## 1. System Overview
This project implements a complete cloud-native security evaluation and mitigation pipeline on a multi-node Kubernetes cluster. The objective is to deploy a stateful web application, simulate network-level and application-level denial-of-service (DoS/DDoS) attacks, observe real-time metrics via Grafana/Prometheus, capture live packet traffic via `tcpdump`, train unsupervised Machine Learning models (K-Means and DBSCAN) to detect attack signatures, and harden the cluster through application rate limiting and Kubernetes network policies.

```mermaid
flowchart TD
    subgraph MultiNodeCluster["MicroK8s 3-Node Cluster"]
        NodeA["Node A (Master / Control Plane)<br/>• API Server & DNS<br/>• Prometheus & Grafana<br/>• Container Registry (:32000)"]
        NodeB["Node B (Worker Node)<br/>• Bucketlist Pod v1/v2<br/>• PersistentVolume (list.txt)"]
        NodeC["Node C (Worker Node)<br/>• Bucketlist Pod v1/v2<br/>• PersistentVolume (list.txt)"]
        NodeA --> NodeB
        NodeA --> NodeC
    end

    subgraph AttackVectors["Attack Simulation"]
        Hping["hping3<br/>TCP SYN Flood"]
        JMeter["Apache JMeter<br/>HTTP Request Flood"]
    end

    subgraph ObservabilityCapture["Telemetry & Capture"]
        Grafana["Grafana Dashboard<br/>(CPU, Memory, Packet Drops)"]
        Tcpdump["tcpdump (eth0)<br/>output.pcap"]
    end

    subgraph MLPipeline["ML Detection Pipeline"]
        Wireshark["PCAP to CSV<br/>(trimed_set.csv)"]
        FeatureExtract["Feature Extraction<br/>Info_3 (Win), Info_5 (Len)"]
        KMeans["K-Means Clustering<br/>(k=2, Silhouette=0.78)"]
        DBSCAN["DBSCAN Clustering<br/>(eps=0.5, Silhouette=0.96)"]
    end

    subgraph MitigationDefense["Mitigation & Hardening"]
        FlaskLimiter["Flask-Limiter<br/>10 req/min Throttling"]
        NetPol["K8s NetworkPolicy<br/>Port 80 Ingress Filter"]
        IstioFilter["Istio EnvoyFilter<br/>Local Token Bucket"]
    end

    AttackVectors -->|Traffic Flood| MultiNodeCluster
    MultiNodeCluster --> ObservabilityCapture
    Tcpdump --> Wireshark
    Wireshark --> FeatureExtract
    FeatureExtract --> KMeans
    FeatureExtract --> DBSCAN
    KMeans & DBSCAN -->|Attack Signatures Identified| MitigationDefense
    MitigationDefense -->|Re-deploy Hardened v2| MultiNodeCluster
```

---

## 2. Cluster Architecture (Step 1)
- **Node A (Control Plane / Master)**:
  - Manages scheduling, API access, and cluster state.
  - Hosts the internal container registry (`localhost:32000`).
  - Hosts the observability stack (Prometheus Operator, Grafana, Istio control plane).
- **Node B & C (Worker Nodes)**:
  - Run workload pods for the stateful application.
  - Enforce pod anti-affinity to ensure high availability across nodes.

---

## 3. Stateful Application Layer (Step 2)
The target application is **The Bucket List** (`ontaptom/bucketlist`):
- **Runtime**: Python Flask serving dynamic HTML.
- **Statefulness**: Reads and writes bucket list items to `/app-storage/list.txt`.
- **Kubernetes Persistence**:
  - Bound via a `PersistentVolumeClaim` (`bucketlist-storage`, 1Gi, `ReadWriteOnce`).
  - Exposes port 80 via `Service` of type `NodePort` (port 30080) or `LoadBalancer`.

---

## 4. Attack Simulation Vectors (Step 3)
1. **Transport Layer Attack (TCP SYN Flood)**:
   - Tool: `hping3`
   - Command: `sudo hping3 -V -c 10000000 -d 10000000 -S -p 30080 --flood -w 10 <target-ip>`
   - Mechanism: Transmits unacknowledged SYN packets at high packet-per-second (pps) rates with fixed window size (`-w 10`) and payload padding (`-d 120`). Overwhelms the Linux kernel TCP connection backlog (SYN cookies / half-open queue).
2. **Application Layer Attack (HTTP Flood / DoS)**:
   - Tool: `Apache JMeter`
   - Plan: `attacks/jmeter/http_attack_plan.jmx`
   - Mechanism: Concurrent worker threads issue rapid GET and POST requests against `/`, exhausting web server worker processes and file I/O locks on `/app-storage/list.txt`.

---

## 5. Telemetry & Packet Capture (Steps 4 & 5)
- **Prometheus & Grafana**:
  - Monitors pod CPU throttling, memory spikes, container network RX/TX bytes, and dropped TCP segments.
- **`tcpdump` Packet Sniffing**:
  - Attached directly to the container interface `eth0`:
    `microk8s kubectl exec -it <pod> -- tcpdump -i eth0 -w /output.pcap`
  - Exported to host machine using `kubectl cp`.

---

## 6. Machine Learning Anomaly Detection Pipeline (Steps 6, 7 & 8)

### Feature Extraction:
From the raw Wireshark/tshark packet log, standard metadata includes:
`['No.', 'Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info']`.

The `Info` column contains TCP protocol headers formatted as key-value pairs.
A regex extractor decomposes this into structured features:
$$\text{Regex: } (\backslash w+)\backslash s*=\backslash s*(\backslash d+)\backslash s*(\backslash w+)?\backslash s*=\backslash s*(\backslash d+)?\backslash s*(\backslash w+)?\backslash s*=\backslash s*(\backslash d+)?$$

Extracted features:
- `Info_3`: TCP Window Size (`Win`)
- `Info_5`: Packet/Payload Length (`Len`)

### Clustering Models:
1. **K-Means Clustering ($k=2$)**:
   - Minimizes within-cluster sum of squares:
     $$\arg\min_S \sum_{i=1}^k \sum_{\mathbf{x} \in S_i} ||\mathbf{x} - \boldsymbol{\mu}_i||^2$$
   - Partitions traffic into normal traffic ($S_0$) and attack traffic ($S_1$).
   - Evaluated using **Silhouette Score**:
     $$s(i) = \frac{b(i) - a(i)}{\max(a(i), b(i))}$$
     Observed Score: **~0.7855** (indicating distinct, non-overlapping clusters).
2. **DBSCAN (Density-Based Spatial Clustering of Applications with Noise)**:
   - Parameters: $\varepsilon = 0.5$, $\text{MinPts} = 5$.
   - Density-reachable grouping filters out arbitrary network noise (label `-1`) while isolating the dense attack cluster.
   - Observed Score: **~0.9649** on standardized feature space.
3. **Dimensionality Reduction (PCA)**:
   - Reduces multi-dimensional TCP metrics to 2 Principal Components for 2D visualization (`cluster_kmeans.png`, `cluster_dbscan.png`).

---

## 7. Defense & Mitigation Architecture (Steps 9 & 10)
Defense in Depth is implemented across three tiers:

1. **Application-Level Defense (`Flask-Limiter`)**:
   - Client IP tracking via `get_remote_address`.
   - Default route policy: `5 per minute`.
   - Main route (`/`): `10 per minute`.
   - Excess packets receive immediate **HTTP 429 Too Many Requests**, preventing file I/O exhaustion.
2. **Kubernetes NetworkPolicy**:
   - `k8s/security/network-policy.yaml`: Restricts pod ingress solely to authorized HTTP port 80 traffic and limits egress solely to DNS (port 53), dropping raw unwanted probing.
3. **Service Mesh Ingress Defense (`Istio EnvoyFilter`)**:
   - Token-bucket rate limiter at the Envoy sidecar level (`k8s/security/istio-rate-limit.yaml`), dropping excessive SYN/HTTP floods before requests ever enter the application container.
