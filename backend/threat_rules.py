from dataclasses import dataclass
from typing import Dict, List, Tuple

def severity_label(score: int) -> str:
    """
    0–100 severity scale:
    90–100 → Critical
    70–89  → High
    50–69  → Medium
    30–49  → Low
    else   → Info
    """
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 50:
        return "Medium"
    if score >= 30:
        return "Low"
    return "Info"

@dataclass(frozen=True)
class ThreatItem:
    name: str
    score: int
    keywords: List[str]

CATEGORIES: Dict[str, List[ThreatItem]] = {
    "Malware Threats": [
        ThreatItem("ransomware", 95, ["ransomware", "encrypt your files", "decrypt key", "ransom note"]),
        ThreatItem("trojan", 80, ["trojan", "remote access trojan", "rat malware"]),
        ThreatItem("worm", 75, ["worm", "self-replicat"]),
        ThreatItem("spyware", 65, ["spyware", "steal information", "surveillance software"]),
        ThreatItem("adware", 40, ["adware", "unwanted ads", "browser hijacker"]),
        ThreatItem("rootkit", 90, ["rootkit", "kernel-level", "hide processes"]),
        ThreatItem("keylogger", 70, ["keylogger", "keystroke logging"]),
        ThreatItem("botnet malware", 80, ["botnet", "command and control", "c2 server"]),
        ThreatItem("cryptojacking", 65, ["cryptojacking", "mining script", "coinhive", "minero"]),
        ThreatItem("logic bomb", 85, ["logic bomb", "time bomb code", "trigger condition"]),
        ThreatItem("stealth malware", 80, ["stealth malware", "evasive malware", "anti-analysis"]),
    ],
    "Network Attacks": [
        ThreatItem("ddos attack", 70, ["ddos", "distributed denial of service"]),
        ThreatItem("denial_of_service", 70, ["dos attack", "denial of service"]),
        ThreatItem("man_in_the_middle", 75, ["man in the middle", "mitm"]),
        ThreatItem("dns_spoofing", 70, ["dns spoof", "dns poisoning"]),
        ThreatItem("arp_poisoning", 65, ["arp poisoning", "arp spoof"]),
        ThreatItem("packet_sniffing", 60, ["packet sniff", "sniffing traffic"]),
        ThreatItem("session_hijacking", 75, ["session hijack", "cookie hijack"]),
        ThreatItem("rogue_access_point", 70, ["rogue access point", "evil twin wifi"]),
        ThreatItem("eavesdropping", 60, ["eavesdropping", "listen to traffic"]),
    ],
    "Exploitation Attacks": [
        ThreatItem("zero_day exploit", 95, ["zero day", "0day", "unknown vulnerability"]),
        ThreatItem("exploit_kit", 85, ["exploit kit"]),
        ThreatItem("buffer_overflow", 80, ["buffer overflow", "stack overflow"]),
        ThreatItem("privilege_escalation", 90, ["privilege escalation", "eop exploit"]),
        ThreatItem("firmware_attack", 90, ["firmware attack", "uefi exploit", "bios exploit"]),
        ThreatItem("container_escape", 85, ["container escape", "docker escape"]),
        ThreatItem("cloud_exploit", 80, ["cloud exploit", "aws exploit", "azure exploit", "gcp exploit"]),
    ],
    "Web Application Attacks": [
        ThreatItem("sql_injection", 85, ["sql injection", "sqli", "union select"]),
        ThreatItem("cross_site_scripting (xss)", 75, ["xss", "cross site scripting", "<script>alert"]),
        ThreatItem("csrf attack", 70, ["csrf", "cross site request forgery"]),
        ThreatItem("drive_by_download", 65, ["drive-by download", "silent download"]),
        ThreatItem("malvertising", 60, ["malvertising", "malicious ad"]),
        ThreatItem("api_abuse", 65, ["api abuse", "rate limit bypass", "api key leak"]),
    ],
    "Credential Attacks": [
        ThreatItem("credential_leak", 80, ["credential leak", "leaked password", "dumped credentials"]),
        ThreatItem("credential_stuffing", 70, ["credential stuffing"]),
        ThreatItem("bruteforce attack", 60, ["bruteforce", "brute force"]),
        ThreatItem("password spraying", 65, ["password spraying"]),
        ThreatItem("unauthorized_access", 70, ["unauthorized access", "account takeover"]),
    ],
    "Social Engineering": [
        ThreatItem("phishing", 70, ["phishing", "verify your account", "urgent action required"]),
        ThreatItem("spear_phishing", 80, ["spear phishing", "targeted phishing"]),
        ThreatItem("social_engineering", 65, ["social engineering", "pretexting", "baiting"]),
        ThreatItem("watering_hole attack", 75, ["watering hole", "watering-hole"]),
    ],
    "Infrastructure / Advanced Threats": [
        ThreatItem("advanced_persistent_threat", 95, ["apt group", "advanced persistent threat", "nation-state actor"]),
        ThreatItem("supply_chain_attack", 90, ["supply chain attack", "dependency confusion", "typosquatting package"]),
        ThreatItem("insider_threat", 80, ["insider threat", "malicious insider"]),
        ThreatItem("shadow_it exposure", 50, ["shadow it", "unauthorized software"]),
        ThreatItem("misconfiguration exploitation", 55, ["misconfiguration", "open s3 bucket", "publicly exposed"]),
        ThreatItem("lateral_movement", 85, ["lateral movement", "pass the hash", "remote exec"]),
    ],
    "Data Threats": [
        ThreatItem("data_breach", 90, ["data breach", "breached database", "exposed records"]),
        ThreatItem("data_exfiltration", 85, ["data exfiltration", "exfiltrate", "stolen data"]),
        ThreatItem("vulnerability_scan", 40, ["vulnerability scan", "nmap scan", "port scan"]),
        ThreatItem("reconnaissance attack", 50, ["reconnaissance", "osint", "footprinting"]),
    ],
    "System Manipulation": [
        ThreatItem("spoofing", 60, ["spoofing", "spoofed"]),
        ThreatItem("tampering", 70, ["tampering", "modified binaries"]),
        ThreatItem("unauthorized_modification", 75, ["unauthorized modification", "unauthorized change"]),
    ],
    "Emerging Threats": [
        ThreatItem("iot_attack", 75, ["iot attack", "router exploit", "camera exploit"]),
        ThreatItem("cloud_attack", 80, ["cloud attack", "cloud compromise"]),
        ThreatItem("firmware_compromise", 90, ["firmware compromise", "signed firmware bypass"]),
    ],
}

def analyze_text(text: str) -> Tuple[List[dict], dict]:
    t = (text or "").lower()

    rows: List[dict] = []
    overall_max = 0
    found_any = False

    for cat_name, threats in CATEGORIES.items():
        cat_score = 0
        matched_threats = []

        for item in threats:
            if any(k.lower() in t for k in item.keywords):
                matched_threats.append(item.name)
                cat_score = max(cat_score, item.score)

        if cat_score > 0:
            found_any = True
            overall_max = max(overall_max, cat_score)

        rows.append({
            "category": cat_name,
            "category_score": cat_score,
            "category_severity": severity_label(cat_score) if cat_score > 0 else "Info",
            "matched_threats": ", ".join(matched_threats) if matched_threats else "",
        })

    summary = {
        "overall_score": overall_max if found_any else 0,
        "overall_severity": severity_label(overall_max) if found_any else "Info",
    }
    return rows, summary
