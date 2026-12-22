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

### Intrusion Detection & Machine Learning Research
1. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). *Isolation Forest*. IEEE International Conference on Data Mining (ICDM), pp. 413–422.
2. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization (CIC-IDS2017)*. ICISSP.
3. Tavallaee, M., Bagheri, E., Lu, W., & Ghorbani, A. A. (2009). *A Detailed Analysis of the KDD CUP 99 Data Set (NSL-KDD)*. IEEE Symposium on Computational Intelligence for Security and Defense Applications (CISDA).
4. *Advanced AI-Powered Intrusion Detection Systems in Cybersecurity Protocols for Network Protection* — ScienceDirect: https://www.sciencedirect.com/science/article/pii/S1877050925010592
5. *AI-Powered Intrusion Detection System for Cybersecurity in Smart Grid Communication Networks* — NJIPST: https://secitsociety.org/index.php/NJIPST/article/view/317
6. *AI-Powered Intelligent Framework for Detection and Prevention of Cybersecurity Attacks using Machine Learning Algorithms* — IEEE Xplore: https://ieeexplore.ieee.org/abstract/document/11496394

### Security Standards & Platform Enforcement Documentation
7. **NIST SP 800-94:** *Guide to Intrusion Detection and Prevention Systems (IDPS)* — National Institute of Standards and Technology.
8. **MITRE ATT&CK:** Enterprise & Network Matrices (Discovery, Credential Access, Command & Control, Exfiltration).
9. **Linux Netfilter / `nftables`:** Official `nftables` kernel packet-filtering documentation (`inet` tables, timed sets, and `CAP_NET_ADMIN`).
10. **Microsoft Windows `NetSecurity`:** Windows Defender Firewall PowerShell (`New-NetFirewallRule` / `Get-NetFirewallRule`) & `netsh advfirewall` documentation.
11. **Apple macOS Packet Filter (`pfctl`) & Application Firewall:** `pf.conf(5)` / `pfctl(8)` and `socketfilterfw(8)` documentation.
12. **RFC 2104 & FIPS 180-4:** Keyed-Hashing for Message Authentication (HMAC) and SHA-256 specifications used by NetSentinel's tamper-evident audit ledger.
