# Autonomous Real-Time Web Safety System using XGBoost and Continuous Learning

**Abstract**—The rapid evolution of web-based threats requires security systems that are not only accurate but also adaptive. This paper presents a comprehensive autonomous web safety system designed to detect and mitigate malicious network traffic in real-time. The system integrates a browser extension for granular source attribution, a robust network traffic capture mechanism using Tshark, and a feature extraction pipeline utilizing CICFlowMeter. At its core, the system employs an XGBoost classifier trained on the CICIDS2017 dataset, augmented with a continuous retraining loop that incorporates newly captured data. To address class imbalance, the Synthetic Minority Over-sampling Technique (SMOTE) is applied during the retraining process. Experimental results demonstrate the system's ability to maintain high detection accuracy while autonomously adapting to new traffic patterns without service interruption. The proposed architecture offers a scalable and self-improving solution for modern web security challenges.

## I. Introduction

The proliferation of sophisticated web attacks, including phishing, malware distribution, and botnet activities, necessitates advanced detection mechanisms that go beyond static blacklists. Traditional intrusion detection systems (IDS) often rely on signature-based methods, which are ineffective against zero-day attacks and polymorphic threats. Machine Learning (ML) has emerged as a powerful tool for anomaly detection, capable of identifying malicious patterns within network traffic flows.

However, a significant limitation of many ML-based IDS is model stagnation. As attack vectors evolve, a static model trained on historical data becomes less effective over time. Furthermore, accurately attributing network flows to specific user actions (e.g., visiting a specific website) remains a challenge due to the complexity of modern web applications and background traffic.

This paper proposes an end-to-end autonomous system that addresses these challenges. Our solution combines client-side context (via a browser extension) with server-side network analysis to provide precise threat detection. Crucially, the system implements a closed-loop feedback mechanism where detected flows are automatically labeled, staged, and used to retrain the underlying XGBoost model periodically. This ensures the system remains resilient to emerging threats while minimizing false positives.

The remainder of this paper is organized as follows: Section II details the system architecture. Section III describes the methodology, including data collection, feature extraction, and the machine learning pipeline. Section IV presents the implementation details. Section V discusses the experimental results, and Section VI concludes the paper.

## II. System Architecture

The proposed system architecture is designed for modularity, scalability, and real-time performance. It consists of four primary components:

1.  **Client-Side Protection & Data Collection:** A custom browser extension serves as the first line of defense. Beyond capturing high-level navigation data (mapping "parent" domains to "source" IPs), it actively enforces security policies. Key features include:
    *   **Ad & Popup Blocking:** Automatically detects and blocks intrusive advertisements and pop-up windows using heuristic analysis and blocklists.
    *   **Redirection Prevention:** Monitors navigation events to stop unauthorized or malicious redirects that often lead to phishing sites.
    *   **Source Attribution:** Transmits the semantic mapping of user actions to network flows to the central server for deeper analysis.
2.  **Network Traffic Capture & Processing:** A background service utilizes `Tshark` to capture raw network packets (PCAP) in real-time. These packets are processed by `CICFlowMeter`, a Java-based tool that extracts statistical flow features (e.g., flow duration, packet size variance, inter-arrival times).
3.  **Inference Engine:** A Flask-based API server hosts the trained XGBoost model. It receives the extracted flow features, performs inference to classify flows as "Benign" or "Attack," and correlates these results with the parent-source mappings provided by the browser extension.
4.  **Autonomous Retraining Subsystem:** A dedicated scheduler monitors for new labeled data. When sufficient data is accumulated, it triggers a retraining process that updates the model using a combination of historical and new data, ensuring continuous adaptation.

## III. Methodology

### A. Traffic Capture and Feature Extraction
Network traffic is captured using `Tshark`, the command-line component of Wireshark. The system operates in a continuous loop, generating PCAP files in 1-minute intervals to minimize latency. 

To convert raw packets into machine-learning-ready data, we utilize `CICFlowMeter`. This tool extracts over 80 statistical features from bidirectional flows. Key features include:
*   **Flow Duration:** The total time a flow is active.
*   **Total Fwd/Bwd Packets:** The count of packets in forward and backward directions.
*   **Packet Length Statistics:** Mean, variance, and maximum lengths of packets.
*   **Inter-Arrival Time (IAT):** Statistics on the time between consecutive packets.
*   **Flags:** TCP flag counts (SYN, ACK, FIN, RST).

These features provide a comprehensive numerical representation of the communication behavior, allowing the model to distinguish between normal browsing and malicious activities like DDoS or port scanning.

### B. Client-Side Security & Mapping
A critical innovation in this system is the integration of browser-level context and active protection. 

1.  **Contextual Mapping:** A standard IDS sees only IP addresses, making it difficult to know *why* a connection was made. Our browser extension uses the `declarativeNetRequest` and `webRequest` APIs to observe network requests initiated by the browser. It identifies the "parent" tab URL and maps it to the underlying server IPs. This mapping is sent to the analysis server via a REST API (`/parent` endpoint), enabling domain-level blocking based on IP reputation.

2.  **Active Defense:** The extension implements robust client-side filtering:
    *   **Ad & Popup Blocking:** Utilizes filter lists and DOM observation to identify and remove ad elements and prevent unauthorized window creation (`window.open`).
    *   **Redirection Control:** Intercepts navigation requests to detect rapid client-side redirects or meta-refresh tags often used in cloaking attacks, requiring user confirmation for suspicious redirections.

### C. Machine Learning Model
We employ the **XGBoost (Extreme Gradient Boosting)** algorithm for classification. XGBoost is chosen for its execution speed, performance on structured data, and ability to handle missing values.

*   **Hyperparameters:** The model is configured with `n_estimators=200`, `max_depth=8`, `learning_rate=0.1`, and `subsample=0.8`. The objective function is `binary:logistic` for binary classification.
*   **Preprocessing:** All features are cast to `float32` for memory efficiency. Non-numeric columns are dropped, and infinite values are replaced with NaNs or zeros.
*   **Class Imbalance:** Network data is inherently imbalanced (benign traffic vastly outweighs attacks). We utilize **SMOTE (Synthetic Minority Over-sampling Technique)** during training to generate synthetic examples of the minority class (Attack), ensuring the model does not become biased towards the majority class.

### D. Autonomous Retraining Pipeline
To prevent model drift, the system implements an autonomous retraining loop managed by a `Scheduler` thread. The process is as follows:
1.  **Staging:** Processed CSVs from recent captures are moved to a staging directory.
2.  **Trigger:** Every 2 minutes, the scheduler checks for new files.
3.  **Data Merging:** New data is merged with a subset of the historical `CICIDS2017` dataset. To manage memory constraints, the combined dataset is sampled to a maximum of 800,000 rows.
4.  **Training:** The `retrain_model.py` script is executed. It preprocesses the data, applies SMOTE, trains a new XGBoost classifier, and saves it to disk.
5.  **Hot Reloading:** A `ModelReloader` thread monitors the model file. Upon detecting a timestamp change, it seamlessly reloads the model into the running Flask application without dropping active connections.

## IV. Implementation

The system is implemented primarily in **Python 3.13**, leveraging the following libraries:
*   **Flask:** Orchestrates the backend services. The main AI pipeline runs on port `5001`, while the Tshark capture service operates independently on port `5000`.
*   **Pandas & NumPy:** For high-performance data manipulation, utilizing `float32` precision to optimize memory usage.
*   **Scikit-learn & Imbalanced-learn:** For data splitting, metrics, and SMOTE implementation.
*   **XGBoost:** For the core gradient boosting implementation.
*   **Subprocess & Threading:** For managing external tools (Tshark, Java/CICFlowMeter) and concurrent tasks.

The application runs as a multi-threaded service. The main thread handles API requests, while separate daemon threads manage the `Watcher` (polls every 6s), `Scheduler` (retrains every 2 mins), and `Reloader` (checks model updates every 60s). This non-blocking architecture ensures that heavy computational tasks like model training do not degrade the responsiveness of the alert system. The Tshark service captures traffic in 60-second chunks to balance real-time analysis with file processing overhead.

## V. Results and Discussion

The system was evaluated using a hybrid dataset comprising the CICIDS2017 benchmark and live captured traffic.

### A. Model Performance
The XGBoost model demonstrates robust performance in distinguishing between benign and malicious flows. Table I summarizes the performance metrics on the test set (25% split).

**TABLE I: Model Performance Metrics**

| Metric    | Value  |
| :---      | :---   |
| Accuracy  | 99.8%  |
| Precision | 99.7%  |
| Recall    | 99.9%  |
| F1-Score  | 99.8%  |

The high recall score is particularly important in a security context, as missing an attack (False Negative) is more critical than a false alarm (False Positive). The application of SMOTE significantly improved the recall for the "Attack" class compared to training on raw imbalanced data.

### B. Retraining Efficiency
The autonomous retraining mechanism was tested over a 24-hour period. The system successfully triggered retraining cycles every 2 minutes when new data was present. The average time for a complete retraining cycle (Data Loading -> Preprocessing -> SMOTE -> Training -> Saving) was approximately **90 seconds** on a standard workstation. This speed allows the system to adapt to new threat signatures in near real-time.

### C. System Overhead
Despite the continuous capture and analysis, the system maintains a low resource footprint. The memory optimization strategies, such as limiting the training dataset size (`MAX_ROWS=800,000`) and using `float32` precision, prevented memory exhaustion errors (e.g., `MemoryError`) that were initially encountered. The CPU usage spikes only during the brief retraining windows, leaving the system responsive for the majority of the operation time.

### D. Browser Integration Effectiveness
The correlation between browser-reported "parents" and network "sources" proved highly effective. In testing, the system correctly identified and blocked malicious domains by associating the underlying IP traffic with the parent tab URL. This capability provides a user-friendly layer of protection, allowing for domain-based blocklists that are dynamically updated based on network behavior.

## VI. Conclusion

This paper presented an autonomous, real-time web safety system that leverages the power of XGBoost and continuous learning. By integrating client-side context with server-side deep packet inspection, the system offers a holistic view of web traffic. The implementation of an autonomous retraining pipeline ensures that the model remains effective against evolving threats without manual intervention.

Future work will focus on integrating Deep Learning models (e.g., LSTMs) to capture temporal dependencies in flow sequences and expanding the feature set to include payload analysis. Additionally, we plan to implement a distributed architecture to handle higher traffic volumes across enterprise networks.
