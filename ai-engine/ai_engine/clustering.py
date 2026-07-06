"""
Campaign clustering - groups attacker IPs by shared behavioral signals.

Runs every CLUSTERING_INTERVAL_SECONDS. Uses Union-Find to merge IPs that share
any of these signals (in priority order):

  1. Same malware family   (mb_malware_families in mirage-enrichment)
  2. Same SSH client banner (version field in cowrie.client.version events)
  3. Same non-trivial credential pair (username+password in cowrie login events)

Results are upserted into mirage-campaigns indexed by campaign_id.
"""

import hashlib
import logging
from collections import defaultdict
from datetime import datetime, timezone

from elasticsearch import Elasticsearch
from . import config, es_client as _es

log = logging.getLogger(__name__)


# Union-Find

class _UnionFind:
    def __init__(self):
        self._p: dict[str, str] = {}

    def find(self, x: str) -> str:
        if x not in self._p:
            self._p[x] = x
        if self._p[x] != x:
            self._p[x] = self.find(self._p[x])
        return self._p[x]

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self._p[rb] = ra

    def groups(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = defaultdict(set)
        for x in self._p:
            out[self.find(x)].add(x)
        return dict(out)


# Signal extractors

def _malware_family_groups(es: Elasticsearch) -> dict[str, list[str]]:
    """Return {family: [ip, ...]} from the enrichment index."""
    try:
        resp = es.search(
            index=config.ENRICHMENT_INDEX,
            body={
                "size": 0,
                "query": {"exists": {"field": "mb_malware_families"}},
                "aggs": {
                    "by_family": {
                        "terms": {
                            "field": "mb_malware_families",
                            "size": 100,
                            "min_doc_count": config.MIN_CLUSTER_SIZE,
                        },
                        "aggs": {"ips": {"terms": {"field": "ip", "size": 2000}}},
                    }
                },
            },
            ignore_unavailable=True,
        )
    except Exception as e:
        log.warning("Malware family aggregation failed: %s", e)
        return {}

    result: dict[str, list[str]] = {}
    for b in resp.get("aggregations", {}).get("by_family", {}).get("buckets", []):
        ips = [ib["key"] for ib in b.get("ips", {}).get("buckets", [])]
        if len(ips) >= config.MIN_CLUSTER_SIZE:
            result[b["key"]] = ips
    return result


_GENERIC_SSH_BANNERS = frozenset({
    "SSH-2.0-OpenSSH_7.4",
    "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7",
    "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.10",
    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
    "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2",
    "SSH-2.0-OpenSSH_8.0",
    "SSH-2.0-OpenSSH_8.4p1",
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
})


def _ssh_banner_groups(es: Elasticsearch) -> dict[str, list[str]]:
    """Return {banner: [ip, ...]} from cowrie client.version events."""
    try:
        resp = es.search(
            index="mirage-cowrie-*",
            body={
                "size": 0,
                "query": {"term": {"eventid": "cowrie.client.version"}},
                "aggs": {
                    "by_banner": {
                        "terms": {
                            "field": "version",
                            "size": 300,
                            "min_doc_count": config.MIN_CLUSTER_SIZE,
                        },
                        "aggs": {"ips": {"terms": {"field": "src_ip", "size": 1000}}},
                    }
                },
            },
            ignore_unavailable=True,
        )
    except Exception as e:
        log.warning("SSH banner aggregation failed: %s", e)
        return {}

    result: dict[str, list[str]] = {}
    for b in resp.get("aggregations", {}).get("by_banner", {}).get("buckets", []):
        banner = b["key"]
        if not banner or banner in _GENERIC_SSH_BANNERS:
            continue
        ips = [ib["key"] for ib in b.get("ips", {}).get("buckets", [])]
        if len(ips) >= config.MIN_CLUSTER_SIZE:
            result[banner] = ips
    return result


_COMMON_USERNAMES = frozenset({
    "root", "admin", "user", "test", "guest", "pi", "ubuntu", "oracle",
    "postgres", "deploy", "ec2-user", "centos", "vagrant", "Administrator",
})
_COMMON_PASSWORDS = frozenset({
    "", "root", "admin", "password", "123456", "1234", "12345", "pass",
    "admin123", "password1", "test", "qwerty", "letmein",
})


def _credential_groups(es: Elasticsearch) -> dict[str, list[str]]:
    """Return {'user:pass': [ip, ...]} for non-trivial credential pairs."""
    try:
        resp = es.search(
            index="mirage-cowrie-*",
            body={
                "size": 0,
                "query": {"terms": {"eventid": ["cowrie.login.success", "cowrie.login.failed"]}},
                "aggs": {
                    "by_user": {
                        "terms": {"field": "username", "size": 200, "min_doc_count": 2},
                        "aggs": {
                            "by_pass": {
                                "terms": {"field": "password", "size": 30, "min_doc_count": 2},
                                "aggs": {"ips": {"terms": {"field": "src_ip", "size": 500}}},
                            }
                        },
                    }
                },
            },
            ignore_unavailable=True,
        )
    except Exception as e:
        log.warning("Credential aggregation failed: %s", e)
        return {}

    result: dict[str, list[str]] = {}
    for ub in resp.get("aggregations", {}).get("by_user", {}).get("buckets", []):
        uname = ub["key"]
        if uname in _COMMON_USERNAMES:
            continue
        for pb in ub.get("by_pass", {}).get("buckets", []):
            pword = pb["key"]
            if pword in _COMMON_PASSWORDS:
                continue
            ips = [ib["key"] for ib in pb.get("ips", {}).get("buckets", [])]
            if len(ips) >= config.MIN_CLUSTER_SIZE:
                result[f"{uname}:{pword}"] = ips
    return result


# Cluster assembly

_SIGNAL_PRIORITY = {"malware_family": 0, "ssh_banner": 1, "credential": 2}


def _cluster_id(signal_key: str) -> str:
    return "camp_" + hashlib.md5(signal_key.encode()).hexdigest()[:12]


def _cluster_name(basis: str, signal_key: str) -> str:
    if basis == "malware_family":
        return signal_key.replace("_", " ").title()
    if basis == "ssh_banner":
        banner = signal_key
        for prefix in ("SSH-2.0-", "SSH-1.99-", "SSH-1.5-"):
            if banner.startswith(prefix):
                banner = banner[len(prefix):]
                break
        return (banner or "unknown-banner")[:50]
    if basis == "credential":
        return signal_key.split(":")[0] + "-spray"
    return (signal_key or "unknown")[:50]


def build_clusters(es: Elasticsearch) -> list[dict]:
    """Build all clusters and return a list of dicts ready for ES upsert."""
    now = datetime.now(timezone.utc).isoformat()
    uf  = _UnionFind()

    log.info("Clustering: fetching signal groups...")
    malware_groups = _malware_family_groups(es)
    ssh_groups     = _ssh_banner_groups(es)
    cred_groups    = _credential_groups(es)
    log.info(
        "  signals - malware_family: %d  ssh_banner: %d  credential: %d",
        len(malware_groups), len(ssh_groups), len(cred_groups),
    )

    # Collect all (basis, signal_key, ips) and run Union-Find
    all_signals: list[tuple[str, str, list[str]]] = []
    for family, ips in malware_groups.items():
        all_signals.append(("malware_family", family, ips))
        for ip in ips[1:]:
            uf.union(ips[0], ip)
    for banner, ips in ssh_groups.items():
        all_signals.append(("ssh_banner", banner, ips))
        for ip in ips[1:]:
            uf.union(ips[0], ip)
    for cred, ips in cred_groups.items():
        all_signals.append(("credential", cred, ips))
        for ip in ips[1:]:
            uf.union(ips[0], ip)

    raw_groups = uf.groups()
    valid_groups: dict[str, set[str]] = {
        root: members
        for root, members in raw_groups.items()
        if len(members) >= config.MIN_CLUSTER_SIZE
    }

    if not valid_groups:
        log.info("Clustering: no clusters found.")
        return []

    log.info(
        "Clustering: %d clusters covering %d IPs total",
        len(valid_groups), sum(len(v) for v in valid_groups.values()),
    )

    # Map each valid cluster root → list of (basis, signal_key, coverage_count)
    cluster_signals: dict[str, list[tuple[str, str, int]]] = {r: [] for r in valid_groups}
    for basis, signal_key, ips in all_signals:
        coverage: dict[str, int] = {}
        for ip in ips:
            root = uf.find(ip)
            if root in valid_groups:
                coverage[root] = coverage.get(root, 0) + 1
        for root, count in coverage.items():
            cluster_signals[root].append((basis, signal_key, count))

    for root in valid_groups:
        cluster_signals[root].sort(key=lambda s: (_SIGNAL_PRIORITY.get(s[0], 99), -s[2]))

    # Bulk-fetch enrichment data for all clustered IPs
    all_ips = list({ip for members in valid_groups.values() for ip in members})
    enrichment: dict[str, dict] = {}
    for i in range(0, len(all_ips), 500):
        batch = all_ips[i : i + 500]
        try:
            resp = es.mget(index=config.ENRICHMENT_INDEX, body={"ids": batch})
            for d in resp.get("docs", []):
                if d.get("found"):
                    src = d.get("_source") or {}
                    ip  = src.get("ip") or d.get("_id", "")
                    if ip:
                        enrichment[ip] = src
        except Exception as e:
            log.warning("Enrichment mget batch %d failed: %s", i // 500, e)

    clusters: list[dict] = []
    for root, members in valid_groups.items():
        sigs = cluster_signals[root]
        best_basis, best_key = (sigs[0][0], sigs[0][1]) if sigs else ("unknown", root)

        member_list = sorted(members)
        countries:      dict[str, int] = defaultdict(int)
        scores:         list[int]       = []
        malware_seen:   list[str]       = []
        first_seen_ts:  list[str]       = []
        last_seen_ts:   list[str]       = []

        for ip in member_list:
            doc = enrichment.get(ip, {})
            if doc.get("country"):
                countries[doc["country"]] += 1
            s = doc.get("threat_score")
            if s is not None:
                scores.append(s)
            for fam in (doc.get("mb_malware_families") or []):
                if fam and fam not in malware_seen:
                    malware_seen.append(fam)
            if doc.get("first_seen"):
                first_seen_ts.append(doc["first_seen"])
            if doc.get("last_seen"):
                last_seen_ts.append(doc["last_seen"])

        ssh_banners = [
            sk for bs, sk, _ in sigs if bs == "ssh_banner"
        ][:5]
        dominant_creds = [
            sk.split(":", 1) for bs, sk, _ in sigs if bs == "credential"
        ][:5]

        cluster: dict = {
            "campaign_id":               _cluster_id(best_key),
            "name":                      _cluster_name(best_basis, best_key),
            "cluster_basis":             best_basis,
            "signal_key":                best_key,
            "member_count":              len(member_list),
            "member_ips":                member_list[:500],
            "dominant_malware_families": malware_seen[:10],
            "dominant_ssh_banners":      ssh_banners,
            "dominant_credentials":      dominant_creds,
            "top_country":               max(countries, key=countries.__getitem__) if countries else None,
            "country_breakdown":         dict(sorted(countries.items(), key=lambda x: -x[1])[:15]),
            "threat_score_avg":          round(sum(scores) / len(scores)) if scores else 0,
            "threat_score_max":          max(scores) if scores else 0,
            "threat_score_min":          min(scores) if scores else 0,
            "first_seen":                min(first_seen_ts) if first_seen_ts else None,
            "last_seen":                 max(last_seen_ts) if last_seen_ts else None,
            "updated_at":                now,
        }
        clusters.append(cluster)

    clusters.sort(key=lambda c: -c["member_count"])
    return clusters


def run_clustering(es: Elasticsearch) -> dict:
    """Run one full clustering pass. Returns {clusters, ips_clustered, errors}."""
    stats: dict = {"clusters": 0, "ips_clustered": 0, "errors": 0}
    try:
        _es.ensure_campaigns_index(es)
        clusters = build_clusters(es)
        if clusters:
            _es.upsert_campaigns(es, clusters)
            stats["clusters"]      = len(clusters)
            stats["ips_clustered"] = sum(c["member_count"] for c in clusters)
    except Exception as e:
        log.error("Clustering run failed: %s", e, exc_info=True)
        stats["errors"] += 1
    return stats
