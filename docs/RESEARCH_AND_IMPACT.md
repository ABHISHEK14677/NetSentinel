# NetSentinel — Research, Benchmark Validation & Impact

## 1. Benchmark Dataset Alignment

NetSentinel's feature extraction (`netsentinel/threat_engine/feature_extractor.py`) and Isolation Forest anomaly scoring (`netsentinel/threat_engine/ml_engine.py`) are designed around flow- and host-level behavioral indicators established in standard intrusion-detection benchmarks:

- **CIC-IDS2017:** Flow duration, packet/byte rates, port-scan fan-out, brute-force burst counts, DoS/DDoS rate spikes, and anomalous outbound/exfiltration ratios.
- **NSL-KDD:** Connection frequency, service/port diversity, failed-login indicators, and protocol-level anomaly features.

> **Note:** NetSentinel's Isolation Forest model operates on live/simulated runtime telemetry rather than static offline datasets alone, and pairs ML scores with deterministic correlation and allowlist safeguards (`AI_ANOMALY` alone cannot trigger unreviewed permanent blocks).

## 2. UN Sustainable Development Goals (SDG) Alignment

- **SDG 9 — Industry, Innovation, and Infrastructure:** Strengthens resilient digital and network infrastructure across Linux, Windows, macOS, and edge gateways (Raspberry Pi / ESP32) with automated, verifiable defense.
- **SDG 16 — Peace, Justice, and Strong Institutions:** Protects institutional, academic, and enterprise networks from cyberattacks while preserving accountability through an **HMAC-SHA256 tamper-evident audit ledger** and operator approval workflows.

## 3. Academic & Technical References

1. *Advanced AI-Powered Intrusion Detection Systems in Cybersecurity Protocols for Network Protection* — ScienceDirect: https://www.sciencedirect.com/science/article/pii/S1877050925010592
2. *AI-Powered Intrusion Detection System for Cybersecurity in Smart Grid Communication Networks* — NJIPST: https://secitsociety.org/index.php/NJIPST/article/view/317
3. *AI-Powered Intelligent Framework for Detection and Prevention of Cybersecurity Attacks using Machine Learning Algorithms* — IEEE Xplore: https://ieeexplore.ieee.org/abstract/document/11496394
