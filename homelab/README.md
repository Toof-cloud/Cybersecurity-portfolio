# Homelab & Live Threat Intelligence

Cloud-hosted SOC sensors, live adversary telemetry, SIEM engineering, and malware triage.

| Project | Stack | Telemetry & Outputs |
|---|---|---|
| [Cloud SSH Honeypot (Cowrie) & Threat Intel SOC](cowrie-honeypot-soc/) | Azure (`Ubuntu 24.04`, NSG JIT), Docker (`Cowrie v3.1.5`), Splunk Enterprise v9.2.1, Sigma, Python | **10,301 live events**, 4-panel Splunk SimpleXML dashboard, **5 Sigma + 6 SPL detections**, static ELF case study of `.16` (`Mexals`) rootkit/XMRig miner |
