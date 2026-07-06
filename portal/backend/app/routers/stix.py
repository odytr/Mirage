from datetime import datetime, timezone

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response

from ..auth import CurrentAdmin
from .. import es_client, audit as _audit

router = APIRouter(prefix="/api/stix", tags=["stix"])


@router.get("/bundle")
def stix_bundle(
    request: Request,
    _user: CurrentAdmin,
    min_score: int = Query(default=0, ge=0, le=100, description="Minimum threat score to include"),
    limit: int = Query(default=500, ge=1, le=2000, description="Maximum number of IPs to export"),
):
    try:
        from stix2 import Indicator, Bundle
    except ImportError:
        from fastapi import HTTPException
        raise HTTPException(status_code=503, detail="stix2 library not installed")

    docs, _ = es_client.search_threats(min_score=min_score, page=1, page_size=limit)
    now = datetime.now(timezone.utc)
    indicators = []

    def _to_dt(raw):
        """stix2 wants a datetime or an ISO string ending in 'Z'.
        Python's isoformat() emits '+00:00', which stix2 rejects, so just
        pass datetime objects directly."""
        if not raw:
            return now
        try:
            s = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
            return datetime.fromisoformat(s)
        except Exception:
            return now

    for doc in docs:
        ip = doc.get("ip", "")
        if not ip:
            continue

        score   = doc.get("threat_score", 0)
        tags    = doc.get("threat_tags") or []
        country = doc.get("country") or "Unknown"
        org     = doc.get("org") or "Unknown"

        parts = [f"Threat score: {score}/100", f"Country: {country}"]
        if org != "Unknown":
            parts.append(f"Org: {org}")
        if doc.get("abuse_score"):
            parts.append(f"AbuseIPDB confidence: {doc['abuse_score']}%")
        if doc.get("vt_malicious"):
            parts.append(f"VirusTotal detections: {doc['vt_malicious']}/{doc.get('vt_total', '?')}")
        if doc.get("gn_classification"):
            parts.append(f"GreyNoise: {doc['gn_classification']}")
        if doc.get("otx_pulse_count"):
            parts.append(f"OTX pulses: {doc['otx_pulse_count']}")
        if doc.get("mb_malware_families"):
            parts.append(f"Malware families: {', '.join(doc['mb_malware_families'])}")

        kwargs: dict = dict(
            name=f"Malicious IP: {ip}",
            description=". ".join(parts) + ".",
            pattern=f"[ipv4-addr:value = '{ip}']",
            pattern_type="stix",
            indicator_types=["malicious-activity"],
            valid_from=_to_dt(doc.get("enriched_at")),
            confidence=min(100, max(0, score)),
        )
        # stix2 throws on empty labels list
        if tags:
            # colons not valid in stix labels
            kwargs["labels"] = [t.replace(":", "-") for t in tags[:10]]

        try:
            indicators.append(Indicator(**kwargs))
        except Exception:
            continue

    bundle = Bundle(objects=indicators) if indicators else Bundle()
    date_str = now.strftime("%Y-%m-%d")
    _audit.log_action("stix_export", f"{len(indicators)} indicators", _user, request)

    return Response(
        content=bundle.serialize(pretty=True),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="mirage-stix-{date_str}.json"'},
    )
