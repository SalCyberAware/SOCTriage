"""Read-only export of cases as JSON lines, for loading into a SIEM.

One case becomes one line: a flat JSON object with a timestamp, the case id,
severity, verdict, source and a short enrichment summary. Nothing here reads
the database or changes a case; the routes pass in cases they already loaded
through the caller's scope, exactly as GET /api/cases does.

Left out on purpose: analyst notes, the timeline and the generated report
text. They are free text an analyst or the model wrote, and a SIEM export is
often forwarded somewhere with wider access than the case view. They remain
available from GET /api/cases/{id}.
"""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from typing import Any

from models import Case

#: Identifies where the line came from, for SIEM routing and parsing rules.
SOURCE = "soctriage"

#: Bumped if a field is renamed or removed, so a SIEM parser can tell versions apart.
EXPORT_SCHEMA_VERSION = 1

#: Engine verdicts that count as a hit in the summary.
FLAGGED_VERDICTS = frozenset({"malicious", "suspicious"})


def _enrichment_summary(case: Case) -> dict[str, Any] | None:
    enrichment = case.enrichment
    if enrichment is None:
        return None
    by_verdict = Counter(engine.verdict for engine in enrichment.engines)
    return {
        "verdict": enrichment.verdict,
        "score": enrichment.score,
        "engines_total": len(enrichment.engines),
        "engines_by_verdict": dict(sorted(by_verdict.items())),
        "flagged_engines": sorted(e.id for e in enrichment.engines if e.verdict in FLAGGED_VERDICTS),
    }


def case_to_export_record(case: Case) -> dict[str, Any]:
    """The export record for one case, as a JSON-ready dict.

    ``timestamp`` is the case's last change (``updated_at``), so a case that is
    escalated or closed after an earlier export shows up as a newer event.
    ``created_at`` is there too for the time the case was opened.
    """
    # Serialised through the model so dates and enums match GET /api/cases exactly.
    data = case.model_dump(mode="json", include={"created_at", "updated_at", "status", "severity"})
    report = case.report
    if case.enrichment is not None:
        verdict: str | None = case.enrichment.verdict
    elif report is not None:
        verdict = report.verdict
    else:
        verdict = None
    return {
        "timestamp": data["updated_at"],
        "schema_version": EXPORT_SCHEMA_VERSION,
        "source": SOURCE,
        "case_id": case.case_id,
        "severity": data["severity"],
        "verdict": verdict,
        "status": data["status"],
        "created_at": data["created_at"],
        "updated_at": data["updated_at"],
        "ioc": case.ioc,
        "ioc_type": case.ioc_type,
        "enrichment": _enrichment_summary(case),
        "threat_type": report.threat_type if report is not None else None,
        "mitre_technique_ids": [t.technique_id for t in report.mitre_techniques] if report is not None else [],
    }


def to_json_line(case: Case) -> str:
    """One case as one line of JSON, newline terminated."""
    return json.dumps(case_to_export_record(case), ensure_ascii=False, separators=(",", ":")) + "\n"


def to_json_lines(cases: Iterable[Case]) -> str:
    """Cases as JSON lines; empty string for no cases."""
    return "".join(to_json_line(case) for case in cases)
