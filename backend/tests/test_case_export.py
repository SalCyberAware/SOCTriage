"""Tests for the JSON lines case export (services/case_export.py and the
GET /api/export/cases routes).

Uses the shared fixtures in conftest.py: a throwaway database, the test API
key, and session tokens. Cases are seeded through the CaseManager or through
POST /api/triage with enrichment and the AI report stubbed out, so no test
makes an outbound call.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

import audit
from conftest import SESSION_TOKEN_A, SESSION_TOKEN_B
from models import Case, CaseStatus, EngineResult, IOCType, Severity
from routes import triage as triage_route
from services.case_export import (
    EXPORT_SCHEMA_VERSION,
    SOURCE,
    case_to_export_record,
    to_json_line,
    to_json_lines,
)

EXPECTED_KEYS = {
    "timestamp",
    "schema_version",
    "source",
    "case_id",
    "severity",
    "verdict",
    "status",
    "created_at",
    "updated_at",
    "ioc",
    "ioc_type",
    "enrichment",
    "threat_type",
    "mitre_technique_ids",
}


def _lines(body: str) -> list[dict]:
    assert body == "" or body.endswith("\n")
    return [json.loads(line) for line in body.splitlines()]


@pytest.fixture
def seeded_case(manager, make_enrichment, make_report):
    enrichment = make_enrichment(ioc="203.0.113.10", verdict="malicious", score=83)
    enrichment.engines.append(EngineResult(id="abuseipdb", verdict="suspicious"))
    enrichment.engines.append(EngineResult(id="ipinfo", verdict="info"))
    return manager.open_case(
        ioc="203.0.113.10",
        ioc_type=IOCType.IP,
        severity=Severity.HIGH,
        enrichment=enrichment,
        report=make_report(ioc="203.0.113.10", severity=Severity.HIGH, verdict="malicious", score=83),
        analyst_notes="private analyst note about WS-042",
    )


@pytest.fixture
def stub_externals(monkeypatch, make_enrichment, make_report):
    """Stub out the outbound enrichment + AI calls of POST /api/triage."""
    async def fake_enrich(ioc, ioc_type):
        return make_enrichment(ioc=ioc)

    async def fake_generate(enrichment, alert):
        return make_report(ioc=enrichment.ioc)

    monkeypatch.setattr(triage_route, "enrich_ioc", fake_enrich)
    monkeypatch.setattr(triage_route, "generate_report", fake_generate)


@pytest.fixture
def visitors(owner_client, stub_externals):
    a = owner_client(SESSION_TOKEN_A)
    b = owner_client(SESSION_TOKEN_B)
    case_a = a.post("/api/triage", json={"ioc": "198.51.100.1"}).json()["case_id"]
    case_b = b.post("/api/triage", json={"ioc": "198.51.100.2"}).json()["case_id"]
    return {"a": a, "b": b, "case_a": case_a, "case_b": case_b}


class TestRecord:
    def test_has_the_documented_fields(self, seeded_case) -> None:
        assert set(case_to_export_record(seeded_case)) == EXPECTED_KEYS

    def test_core_fields(self, seeded_case) -> None:
        record = case_to_export_record(seeded_case)
        assert record["case_id"] == seeded_case.case_id
        assert record["source"] == SOURCE == "soctriage"
        assert record["schema_version"] == EXPORT_SCHEMA_VERSION
        assert record["severity"] == "high"
        assert record["status"] == "open"
        assert record["verdict"] == "malicious"
        assert record["ioc"] == "203.0.113.10"
        assert record["ioc_type"] == "ip"
        assert record["threat_type"] == "reconnaissance"
        assert record["mitre_technique_ids"] == ["T1071"]

    def test_timestamp_is_the_last_change(self, seeded_case) -> None:
        record = case_to_export_record(seeded_case)
        assert record["timestamp"] == record["updated_at"]
        assert datetime.fromisoformat(record["timestamp"])

    def test_enrichment_summary(self, seeded_case) -> None:
        summary = case_to_export_record(seeded_case)["enrichment"]
        assert summary == {
            "verdict": "malicious",
            "score": 83,
            "engines_total": 3,
            "engines_by_verdict": {"info": 1, "malicious": 1, "suspicious": 1},
            "flagged_engines": ["abuseipdb", "virustotal"],
        }

    def test_free_text_is_left_out(self, seeded_case) -> None:
        line = to_json_line(seeded_case)
        assert "private analyst note" not in line
        assert "Generated incident report for tests." not in line
        assert "Verify the alert" not in line
        assert "0/90 engines flagged this" not in line

    def test_case_without_enrichment_or_report(self) -> None:
        now = datetime(2026, 12, 13, 12, 0, tzinfo=UTC)
        case = Case(
            case_id="ABCDEF12",
            ioc="example.com",
            ioc_type="domain",
            status=CaseStatus.CLOSED,
            severity=Severity.LOW,
            created_at=now,
            updated_at=now,
        )
        record = case_to_export_record(case)
        assert record["verdict"] is None
        assert record["enrichment"] is None
        assert record["threat_type"] is None
        assert record["mitre_technique_ids"] == []
        assert record["status"] == "closed"

    def test_verdict_falls_back_to_the_report(self, make_report) -> None:
        now = datetime(2026, 12, 13, 12, 0, tzinfo=UTC)
        case = Case(
            case_id="ABCDEF13",
            ioc="example.com",
            ioc_type="domain",
            status=CaseStatus.OPEN,
            severity=Severity.MEDIUM,
            created_at=now,
            updated_at=now,
            report=make_report(ioc="example.com", ioc_type="domain", verdict="suspicious"),
        )
        assert case_to_export_record(case)["verdict"] == "suspicious"


class TestLines:
    def test_one_line_per_case(self, seeded_case, manager, make_enrichment, make_report) -> None:
        other = manager.open_case(
            ioc="198.51.100.9",
            ioc_type=IOCType.IP,
            severity=Severity.LOW,
            enrichment=make_enrichment(ioc="198.51.100.9"),
            report=make_report(ioc="198.51.100.9"),
        )
        body = to_json_lines([seeded_case, other])
        assert body.count("\n") == 2
        assert [r["case_id"] for r in _lines(body)] == [seeded_case.case_id, other.case_id]

    def test_no_cases_is_empty(self) -> None:
        assert to_json_lines([]) == ""

    def test_each_line_is_compact_json(self, seeded_case) -> None:
        line = to_json_line(seeded_case)
        assert line.endswith("\n")
        assert "\n" not in line[:-1]
        assert json.loads(line)["case_id"] == seeded_case.case_id


class TestListRoute:
    def test_key_exports_every_case(self, visitors, client) -> None:
        response = client.get("/api/export/cases")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/x-ndjson")
        assert response.headers["content-disposition"] == 'attachment; filename="soctriage-cases.jsonl"'
        ids = {r["case_id"] for r in _lines(response.text)}
        assert ids == {visitors["case_a"], visitors["case_b"]}

    def test_token_exports_only_its_own_cases(self, visitors) -> None:
        for who, mine in (("a", "case_a"), ("b", "case_b")):
            response = visitors[who].get("/api/export/cases")
            assert response.status_code == 200
            assert [r["case_id"] for r in _lines(response.text)] == [visitors[mine]]

    def test_no_credentials_exports_nothing(self, visitors, anon_client) -> None:
        response = anon_client.get("/api/export/cases")
        assert response.status_code == 200
        assert response.text == ""

    def test_matches_the_case_list(self, visitors, client) -> None:
        listed = {c["case_id"]: c for c in client.get("/api/cases").json()}
        for record in _lines(client.get("/api/export/cases").text):
            case = listed[record["case_id"]]
            assert record["updated_at"] == case["updated_at"]
            assert record["created_at"] == case["created_at"]
            assert record["severity"] == case["severity"]
            assert record["status"] == case["status"]


class TestSingleRoute:
    def test_owner_exports_its_case(self, visitors) -> None:
        response = visitors["a"].get(f"/api/export/cases/{visitors['case_a']}")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("application/x-ndjson")
        assert response.headers["content-disposition"] == (
            f'attachment; filename="soctriage-case-{visitors["case_a"]}.jsonl"'
        )
        records = _lines(response.text)
        assert len(records) == 1
        assert records[0]["case_id"] == visitors["case_a"]

    def test_key_exports_any_case(self, visitors, client) -> None:
        response = client.get(f"/api/export/cases/{visitors['case_b']}")
        assert response.status_code == 200
        assert _lines(response.text)[0]["case_id"] == visitors["case_b"]

    def test_another_owners_case_is_the_same_404_as_a_missing_one(self, visitors) -> None:
        other = visitors["a"].get(f"/api/export/cases/{visitors['case_b']}")
        missing = visitors["a"].get("/api/export/cases/FFFFFFFF")
        assert other.status_code == missing.status_code == 404
        assert other.json() == missing.json() == {"detail": "Case not found"}

    def test_no_credentials_is_404(self, visitors, anon_client) -> None:
        assert anon_client.get(f"/api/export/cases/{visitors['case_a']}").status_code == 404


class TestReadOnly:
    def test_export_changes_nothing_and_writes_no_audit_entry(self, visitors, client, monkeypatch) -> None:
        def fail(**_kwargs):
            raise AssertionError("an export must not write an audit entry")

        monkeypatch.setattr(audit, "record", fail)
        before = client.get("/api/cases").json()
        assert client.get("/api/export/cases").status_code == 200
        assert client.get(f"/api/export/cases/{visitors['case_a']}").status_code == 200
        assert client.get("/api/cases").json() == before

    def test_export_does_not_spend_write_allowance(self, visitors, client, monkeypatch) -> None:
        def fail(**_kwargs):
            raise AssertionError("an export must not touch the limiter")

        monkeypatch.setattr(triage_route.limiter, "check_case_write", fail)
        monkeypatch.setattr(triage_route.limiter, "check_triage", fail)
        assert client.get("/api/export/cases").status_code == 200
