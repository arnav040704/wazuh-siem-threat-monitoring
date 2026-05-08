#!/usr/bin/env python3
"""
SOAR Automation: Wazuh -> VirusTotal -> TheHive
Author: Arnav M Pujari
Description: Enriches Wazuh alerts with VirusTotal and creates cases in TheHive.
"""

import json, sys, os, requests, logging
from datetime import datetime

VIRUSTOTAL_API_KEY = os.getenv("VT_API_KEY", "YOUR_VIRUSTOTAL_API_KEY")
THEHIVE_URL        = os.getenv("THEHIVE_URL", "http://localhost:9000")
THEHIVE_API_KEY    = os.getenv("THEHIVE_API_KEY", "YOUR_THEHIVE_API_KEY")
ALERT_LEVEL_THRESHOLD = 10

logging.basicConfig(
    filename="/var/ossec/logs/soar_automation.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

def check_ip_virustotal(ip):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=10)
        r.raise_for_status()
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {
            "ip": ip,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "verdict": "MALICIOUS" if stats.get("malicious", 0) > 0
                       else "SUSPICIOUS" if stats.get("suspicious", 0) > 0 else "CLEAN"
        }
    except Exception as e:
        log.error(f"VT IP lookup failed for {ip}: {e}")
        return {"ip": ip, "verdict": "UNKNOWN"}

def check_hash_virustotal(file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=10)
        r.raise_for_status()
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        return {
            "hash": file_hash,
            "malicious": stats.get("malicious", 0),
            "verdict": "MALICIOUS" if stats.get("malicious", 0) > 0
                       else "SUSPICIOUS" if stats.get("suspicious", 0) > 0 else "CLEAN"
        }
    except Exception as e:
        log.error(f"VT hash lookup failed: {e}")
        return {"hash": file_hash, "verdict": "UNKNOWN"}

def create_thehive_alert(alert, vt_result):
    level = alert.get("rule", {}).get("level", 10)
    severity = 4 if level >= 14 else 3 if level >= 12 else 2

    payload = {
        "title": f"[Wazuh L{level}] {alert.get('rule',{}).get('description','Security Alert')}",
        "description": (
            f"**Level:** {level}\n\n"
            f"**Agent:** {alert.get('agent',{}).get('name','unknown')}\n\n"
            f"**Source IP:** {alert.get('data',{}).get('srcip','N/A')}\n\n"
            f"**VT Verdict:** {vt_result.get('verdict','N/A')}\n\n"
            f"**Raw Alert:**\n```json\n{json.dumps(alert, indent=2)}\n```"
        ),
        "type": "external",
        "source": "Wazuh-SOAR",
        "sourceRef": f"wazuh-{alert.get('id','unknown')}",
        "severity": severity,
        "tags": ["wazuh", f"level-{level}", vt_result.get("verdict","unknown").lower()]
    }

    try:
        r = requests.post(
            f"{THEHIVE_URL}/api/v1/alert",
            headers={"Authorization": f"Bearer {THEHIVE_API_KEY}", "Content-Type": "application/json"},
            json=payload, timeout=15
        )
        r.raise_for_status()
        case_id = r.json().get("_id", "unknown")
        log.info(f"TheHive alert created: {case_id}")
        return case_id
    except Exception as e:
        log.error(f"TheHive alert creation failed: {e}")
        return None

def process_alert(alert_file):
    with open(alert_file) as f:
        alert = json.load(f)

    level = alert.get("rule", {}).get("level", 0)
    if level < ALERT_LEVEL_THRESHOLD:
        log.info(f"Alert level {level} below threshold, skipping.")
        sys.exit(0)

    vt_result = {"verdict": "N/A"}
    src_ip = alert.get("data", {}).get("srcip")
    file_hash = alert.get("syscheck", {}).get("sha256_after")

    if src_ip:
        vt_result = check_ip_virustotal(src_ip)
    elif file_hash:
        vt_result = check_hash_virustotal(file_hash)

    case_id = create_thehive_alert(alert, vt_result)
    print(json.dumps({"status": "success", "case": case_id, "vt": vt_result.get("verdict")}))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 virustotal_thehive_integration.py <alert.json>")
        sys.exit(1)
    process_alert(sys.argv[1])