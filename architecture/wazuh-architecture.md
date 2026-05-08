# Wazuh SIEM — System Architecture
## Author: Arnav M Pujari

```
┌──────────────────────────────────────────────────────────────────┐
│                   SOC MONITORING ENVIRONMENT                      │
│                                                                    │
│  ┌─────────────┐   ┌─────────────┐   ┌──────────────────────┐   │
│  │  Windows    │   │  Linux      │   │  Web Application     │   │
│  │  Endpoint   │   │  Server     │   │  (Apache/Nginx)      │   │
│  │  Wazuh Agent│   │  Wazuh Agent│   │  Log Forwarder       │   │
│  └──────┬──────┘   └──────┬──────┘   └──────────┬───────────┘   │
│         └─────────────────┴──────────────────────┘               │
│                            │  TLS 1.2+                            │
│         ┌──────────────────▼─────────────────────┐              │
│         │         WAZUH MANAGER (Ubuntu)           │              │
│         │  ┌──────────────┐  ┌─────────────────┐  │              │
│         │  │ Log Analysis │  │ Custom Rules     │  │              │
│         │  │ Engine       │  │ 100001 - 100041  │  │              │
│         │  └──────────────┘  └─────────────────┘  │              │
│         │  ┌──────────────┐  ┌─────────────────┐  │              │
│         │  │ FIM Engine   │  │ SOAR (Python)    │  │              │
│         │  └──────────────┘  └────────┬────────┘  │              │
│         └──────────────────────────┬──┼────────────┘              │
│                                    │  │                            │
│                    ┌───────────────┘  └──────────────┐            │
│                    ▼                                  ▼            │
│         ┌──────────────────┐              ┌──────────────────┐   │
│         │  VirusTotal API  │              │ TheHive + Cortex  │   │
│         │  (IP/Hash Reput) │              │ (Case Management) │   │
│         └──────────────────┘              └──────────────────┘   │
│                                                                    │
│         ┌──────────────────────────────────────────────────────┐ │
│         │        Wazuh Dashboard (OpenSearch)                   │ │
│         │   Security Events | FIM Alerts | Agent Status         │ │
│         └──────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

## Network Layout
```
192.168.10.0/24 — Management
├── 192.168.10.10  Wazuh Manager + Dashboard
└── 192.168.10.11  TheHive + Cortex (Docker)

192.168.20.0/24 — Monitored Endpoints
├── 192.168.20.10  Windows Endpoint
└── 192.168.20.20  Linux Server

192.168.30.0/24 — Attack Simulation (Isolated)
└── 192.168.30.10  Kali Linux (Hydra, Nmap)
```

## Data Flow
1. Agents collect logs → send to Manager over TLS (port 1514)
2. Manager matches logs against custom rules
3. Alert generated → SOAR script triggered
4. VirusTotal queried for IP/hash reputation
5. Enriched alert → TheHive case created automatically
6. Cortex analyzers run additional enrichment
7. All events visible in Wazuh Dashboard