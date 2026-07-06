"""
Compute a 0-100 threat score from combined API results.

Score breakdown (max points per source):
  VirusTotal    - up to 25 pts  (malicious engine ratio)
  AbuseIPDB     - up to 25 pts  (confidence score, scaled)
  MetaDefender  - up to 15 pts  (multi-feed verdict + detected_by count)
  OTX           - up to 15 pts  (pulse presence)
  GreyNoise     - up to 10 pts  (malicious classification)
  MalwareBazaar - up to 5 pts   (sample presence)
  Shodan vulns  - up to 5 pts   (CVE presence)
  InternetDB    - up to 8 pts   (free/creditless exposed ports + known CVEs)
  Threat feeds  - up to 30 pts  (offline blocklist / C2 / brute-force matches)

Tags are collected from whichever sources report them.
"""

from typing import Any


def compute(data: dict[str, Any]) -> tuple[int, list[str], dict[str, int]]:
    """Return (score 0-100, threat_tags list, score_breakdown dict)."""
    score = 0
    tags: list[str] = []
    breakdown: dict[str, int] = {
        "vt": 0, "abuseipdb": 0, "metadefender": 0,
        "otx": 0, "greynoise": 0, "malwarebazaar": 0, "shodan": 0,
        "internetdb": 0, "malware_uploads": 0, "feeds": 0,
    }

    # VirusTotal (25 pts)
    # Count-based: each malicious engine = 2 pts, suspicious = 1 pt, cap at 25.
    # Ratio-based scoring unfairly penalised IPs where most free engines skip the
    # check (e.g. 15 malicious / 91 total = 16% ratio → only 4 pts despite 15
    # confirmed malicious detections).
    vt_mal = data.get("vt_malicious", 0)
    vt_sus = data.get("vt_suspicious", 0)
    vt_tot = data.get("vt_total", 0)
    if vt_tot > 0:
        pts = min(25, vt_mal * 2 + vt_sus)
        score += pts
        breakdown["vt"] = pts
    if vt_mal >= 3:
        tags.append("vt:malicious")
    elif vt_sus >= 3:
        tags.append("vt:suspicious")

    # AbuseIPDB (25 pts)
    abuse = data.get("abuse_score", 0)
    pts = int(abuse / 100 * 25)
    score += pts
    breakdown["abuseipdb"] = pts
    if abuse >= 75:
        tags.append("abuse:high-confidence")
    elif abuse >= 25:
        tags.append("abuse:reported")
    if data.get("abuse_is_tor"):
        tags.append("tor-exit-node")
        score = min(100, score + 5)
        breakdown["abuseipdb"] = min(30, breakdown["abuseipdb"] + 5)

    # MetaDefender (15 pts)
    md_verdict    = data.get("md_verdict", "unknown")
    md_detected   = data.get("md_detected_by", 0)
    if md_verdict == "malicious":
        pts = min(15, 8 + md_detected * 2)
        score += pts
        breakdown["metadefender"] = pts
        tags.append("metadefender:malicious")
    elif md_verdict == "suspicious":
        pts = min(8, 4 + md_detected)
        score += pts
        breakdown["metadefender"] = pts
        tags.append("metadefender:suspicious")
    elif md_detected > 0:
        pts = min(4, md_detected)
        score += pts
        breakdown["metadefender"] = pts
        tags.append(f"metadefender:{md_detected}-sources")

    # OTX (15 pts)
    pulses = data.get("otx_pulse_count", 0)
    if pulses > 0:
        pts = min(15, pulses * 3)
        score += pts
        breakdown["otx"] = pts
        tags.append(f"otx:{pulses}-pulses")
    tags.extend(data.get("otx_tags", [])[:5])

    # GreyNoise (10 pts)
    gn_class = data.get("gn_classification", "unknown")
    if gn_class == "malicious":
        score += 10
        breakdown["greynoise"] = 10
        tags.append("greynoise:malicious")
    elif gn_class == "benign":
        score = max(0, score - 5)
        breakdown["greynoise"] = -5
        tags.append("greynoise:benign-scanner")
    if data.get("gn_is_bot"):
        tags.append("greynoise:bot")

    # MalwareBazaar (5 pts)
    mb_count = data.get("mb_sample_count", 0)
    if mb_count > 0:
        pts = min(5, mb_count * 2)
        score += pts
        breakdown["malwarebazaar"] = pts
        tags.append("malwarebazaar:samples")
        for fam in data.get("mb_malware_families", [])[:3]:
            tags.append(f"malware:{fam}")

    # Shodan tags (5 pts)
    # CVE presence alone is rare on attacker IPs; tag-based scoring covers
    # more cases (scanner infrastructure, compromised hosts, TOR exits, etc.)
    _TAG_WEIGHTS = {
        "compromised": 2, "scanner": 2, "tor": 2,
        "vpn": 1, "proxy": 1, "open-dir": 1, "eol-product": 1, "eol-os": 1,
    }
    shodan_tags = data.get("shodan_tags") or []
    pts = min(5, sum(_TAG_WEIGHTS.get(t, 0) for t in shodan_tags))
    if pts > 0:
        score += pts
        breakdown["shodan"] = pts
        hostile = [t for t in shodan_tags if t in _TAG_WEIGHTS]
        tags.append(f"shodan:{','.join(hostile)}")

    # Shodan InternetDB (free, creditless) - exposed services & known CVEs (8 pts)
    idb_vulns = data.get("internetdb_vulns") or []
    if idb_vulns:
        pts = min(8, len(idb_vulns) * 2)
        score += pts
        breakdown["internetdb"] = pts
        tags.append(f"internetdb:{len(idb_vulns)}-cves")
        for cve in idb_vulns[:3]:
            tags.append(f"cve:{cve}")
    if data.get("internetdb_ports"):
        tags.append(f"exposed:{data['internetdb_ports']}-ports")

    # Privacy flags
    if data.get("ipinfo_is_vpn"):
        tags.append("vpn")
    if data.get("ipinfo_is_proxy"):
        tags.append("proxy")

    # Offline threat-intel feeds (30 pts)
    # Hard evidence from public blocklists, matched offline (no API call). Active
    # C2 membership is near-definitive; brute-force lists are honeypot-relevant.
    _FEED_WEIGHTS = {
        "feodo-c2":       25,
        "ssh-bruteforce": 12,
        "spamhaus-drop":  10,
        "cins-badguy":    10,
        "blocklist.de":    8,
        "tor-exit":        5,
    }
    feed_matches = data.get("feed_matches") or []
    if feed_matches:
        pts = min(30, sum(_FEED_WEIGHTS.get(t, 3) for t in feed_matches))
        score += pts
        breakdown["feeds"] = pts
        for t in feed_matches:
            tags.append(f"feed:{t}")
        if len(feed_matches) >= 2:
            tags.append(f"on-{len(feed_matches)}-feeds")

    # Malware uploads from this IP (20 pts)
    # An IP that successfully delivered malware to our honeypot is definitively
    # hostile - hard evidence beats any reputation score.
    uploads = data.get("malware_upload_count", 0)
    if uploads > 0:
        pts = min(20, 10 + uploads * 2)
        score += pts
        breakdown["malware_uploads"] = pts
        tags.append(f"malware:uploader({uploads})")

    score = min(100, score)
    tags = list(dict.fromkeys(tags))
    return score, tags, breakdown
