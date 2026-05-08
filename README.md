# SIEM-Driven Threat Monitoring & Incident Response System
### Author: Arnav M Pujari | Cybersecurity Engineer

> Deployed Wazuh SIEM on Ubuntu with multi-source log collection, custom detection rules, SOAR automation using VirusTotal API and TheHive/Cortex, and attack simulations using Hydra.

---

## 📊 Project Results

| Metric | Value |
|--------|-------|
| Log Sources Integrated | 3 (Windows, Linux, Web App) |
| Custom Detection Rules | 15+ |
| SOAR Automated Actions | 5 |
| Attack Simulations Run | Brute-force, Privilege Escalation, FIM |
| Alert Response Time | Automated (< 30 seconds) |

---

## 📁 Repository Structure

```
wazuh-siem-threat-monitoring/
├── docs/
│   ├── SETUP.md                         # Full Wazuh installation guide
│   └── implementation_plan.md           # WBS and implementation steps
├── rules/
│   └── custom_detection_rules.xml       # 15 custom Wazuh detection rules
├── automation/
│   ├── virustotal_thehive_integration.py  # SOAR Python script
│   └── docker-compose.yml               # TheHive + Cortex setup
├── tests/
│   └── alert_test_cases.md              # 6 test cases with results
└── architecture/
    └── wazuh-architecture.md            # System architecture diagram
```

---

## 🔧 Tools & Technologies

`Wazuh 4.7` `Ubuntu 22.04` `TheHive 5.2` `Cortex 3.1` `VirusTotal API v3` `Hydra` `Python 3.10` `Docker`

---

## 🧠 Key Features

### 1. Multi-Source Log Collection
- Windows endpoints via Wazuh Agent (Event Logs)
- Linux servers (Syslog + Auditd)
- Web applications (Apache/Nginx access logs)

### 2. Custom Detection Rules (rules/custom_detection_rules.xml)
- Brute-force: SSH, RDP, HTTP — Rules 100001–100004
- Unauthorized access patterns — Rules 100010–100012
- File Integrity Monitoring — Rules 100020–100023
- Privilege escalation — Rules 100030–100032
- Network anomalies & port scanning — Rules 100040–100041

### 3. SOAR Automation Pipeline
1. Wazuh generates alert (level 10+)
2. Python script queries VirusTotal for IP/hash reputation
3. Enriched alert auto-creates case in TheHive
4. Cortex analyzers run (GeoIP, Abuse.ch, etc.)

### 4. Attack Simulations using Hydra
```bash
# SSH Brute Force
hydra -l root -P rockyou.txt ssh://<TARGET_IP> -t 4

# HTTP Login Brute Force
hydra -l admin -P rockyou.txt http-post-form "/login:user=^USER^&pass=^PASS^:Invalid" <TARGET>
```

---

## 🚀 Quick Start
See [docs/SETUP.md](docs/SETUP.md) for the full installation guide.

```bash
# 1. Install Wazuh (All-in-One)
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
sudo bash wazuh-install.sh -a

# 2. Start TheHive + Cortex
cd automation/ && docker-compose up -d

# 3. Apply custom rules
cp rules/custom_detection_rules.xml /var/ossec/etc/rules/
systemctl restart wazuh-manager

# 4. Run SOAR script
pip3 install requests thehive4py
python3 automation/virustotal_thehive_integration.py <alert.json>