from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from ..auth import CurrentUser, CurrentEditor, CurrentAdmin
from .. import es_client, gemini_regen

router = APIRouter(prefix="/api/reports", tags=["reports"])


class ReportSummary(BaseModel):
    report_date:      str
    headline:         str
    risk_level:       str
    top_ip_count:     int | None = None
    input_narratives: int | None = None
    input_campaigns:  int | None = None
    ttps:             list[dict] = []
    model:            str | None = None
    analyzed_at:      str | None = None


@router.get("/", response_model=list[ReportSummary])
def list_reports(
    _user: CurrentUser,
    limit:     int      = Query(default=30, ge=1, le=90),
    from_date: str | None = Query(default=None, description="Start date YYYY-MM-DD (inclusive)"),
    to_date:   str | None = Query(default=None, description="End date YYYY-MM-DD (inclusive)"),
):
    """List daily reports (summaries only), optionally filtered by date range."""
    docs = es_client.get_reports(limit=limit, from_date=from_date, to_date=to_date)
    return [
        ReportSummary(
            report_date=d.get("report_date", ""),
            headline=d.get("headline", ""),
            risk_level=d.get("risk_level", "unknown"),
            top_ip_count=d.get("top_ip_count"),
            input_narratives=d.get("input_narratives"),
            input_campaigns=d.get("input_campaigns"),
            ttps=d.get("ttps") or [],
            model=d.get("model"),
            analyzed_at=d.get("analyzed_at"),
        )
        for d in docs
    ]


@router.get("/latest")
def latest_report(_user: CurrentUser):
    """The most recent daily AI threat digest."""
    doc = es_client.get_latest_report()
    if doc is None:
        raise HTTPException(status_code=404, detail="No daily report yet.")
    return doc


@router.post("/{date}/refresh")
def refresh_report(date: str, _admin: CurrentAdmin):
    """Re-compute top_countries, narratives, campaigns, and high-threat count
    for an existing report using current enrichment data. Admin only."""
    try:
        updates = es_client.refresh_report(date)
        return {"status": "refreshed", "date": date, "updates": updates}
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@router.post("/{date}/regenerate")
def regenerate_report(date: str, _admin: CurrentAdmin):
    """Re-generate a heartbeat report using Gemini (with key rotation).
    Deletes the old heartbeat and writes a full LLM digest. Admin only."""
    doc = es_client.get_report_by_date(date)
    if doc and doc.get("risk_level") != "heartbeat":
        raise HTTPException(
            status_code=409,
            detail="Report is not a heartbeat - regeneration only applies to heartbeat reports.",
        )
    try:
        gemini_regen.regenerate_report(date)
    except gemini_regen.NoKeysConfigured as e:
        raise HTTPException(status_code=503, detail=str(e))
    except gemini_regen.AllKeysFailed as e:
        raise HTTPException(status_code=502, detail=f"Gemini unavailable: {e}")
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    # Return the enriched doc (with IP narratives joined in) exactly like GET /{date}
    return es_client.get_report_by_date(date)


@router.get("/{date}")
def get_report_by_date(date: str, _user: CurrentUser):
    """Full report for a specific date (YYYY-MM-DD)."""
    doc = es_client.get_report_by_date(date)
    if doc is None:
        raise HTTPException(status_code=404, detail=f"No report for {date}.")
    return doc
