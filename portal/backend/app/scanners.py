"""Known legitimate internet scanner organisations.

Used by the reporting page to flag IPs before submission so analysts
don't accidentally report Shodan, Censys, etc. to AbuseIPDB.

Matching is done against the enriched IP's `org` field (case-insensitive
substring) and against the `shodan_tags` list. An IP is a scanner if
ANY rule matches.
"""

from __future__ import annotations

# (display_name, url)
KNOWN_SCANNERS: list[dict] = [
    {"name": "Shodan",               "url": "https://shodan.io",               "org_patterns": ["shodan"]},
    {"name": "Censys",               "url": "https://censys.io",               "org_patterns": ["censys"]},
    {"name": "Rapid7 / Project Sonar","url": "https://opendata.rapid7.com",    "org_patterns": ["rapid7", "project sonar"]},
    {"name": "GreyNoise",            "url": "https://greynoise.io",            "org_patterns": ["greynoise"]},
    {"name": "Shadowserver",         "url": "https://www.shadowserver.org",    "org_patterns": ["shadowserver"]},
    {"name": "SecurityScorecard",    "url": "https://securityscorecard.com",   "org_patterns": ["securityscorecard"]},
    {"name": "BinaryEdge",           "url": "https://binaryedge.io",           "org_patterns": ["binaryedge"]},
    {"name": "LeakIX",               "url": "https://leakix.net",              "org_patterns": ["leakix"]},
    {"name": "Palo Alto Networks",   "url": "https://paloaltonetworks.com",    "org_patterns": ["palo alto"]},
    {"name": "Tenable",              "url": "https://tenable.com",             "org_patterns": ["tenable"]},
    {"name": "Qualys",               "url": "https://qualys.com",              "org_patterns": ["qualys"]},
    {"name": "Stretchoid",           "url": "https://stretchoid.com",          "org_patterns": ["stretchoid"]},
    {"name": "RWTH Aachen",          "url": "https://rwth-aachen.de",          "org_patterns": ["rwth", "aachen"]},
    {"name": "University of Michigan","url": "https://umich.edu",              "org_patterns": ["university of michigan"]},
    {"name": "Internet Archive",     "url": "https://archive.org",             "org_patterns": ["internet archive"]},
    {"name": "IPip.net",             "url": "https://ipip.net",                "org_patterns": ["ipip"]},
    {"name": "Fofa",                 "url": "https://fofa.info",               "org_patterns": ["fofa"]},
    {"name": "ZoomEye",              "url": "https://zoomeye.org",             "org_patterns": ["zoomeye", "knownsec"]},
    {"name": "Onyphe",               "url": "https://onyphe.io",               "org_patterns": ["onyphe"]},
    {"name": "Intrinsec",            "url": "https://intrinsec.com",           "org_patterns": ["intrinsec"]},
]


def detect(org: str | None, shodan_tags: list[str] | None, gn_classification: str | None) -> dict | None:
    """Return the matching scanner dict if the IP is a known scanner, else None."""
    org_lower = (org or "").lower()
    tags = shodan_tags or []

    # GreyNoise benign = confirmed background noise scanner
    if gn_classification == "benign":
        return {"name": "Benign Scanner (GreyNoise)", "url": "https://greynoise.io", "org_patterns": []}

    # Shodan tags scanner flag
    if "scanner" in tags:
        for entry in KNOWN_SCANNERS:
            for pat in entry["org_patterns"]:
                if pat in org_lower:
                    return entry
        return {"name": "Internet Scanner", "url": "", "org_patterns": []}

    # Org name match
    for entry in KNOWN_SCANNERS:
        for pat in entry["org_patterns"]:
            if pat and pat in org_lower:
                return entry

    return None
