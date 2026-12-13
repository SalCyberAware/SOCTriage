# Case export (JSON lines)

SOCTriage can export cases as JSON lines (one JSON object per line), the format
most SIEMs and log pipelines ingest directly: Splunk, Elastic, Microsoft
Sentinel, Google SecOps, or a plain `jq` script.

The export is read only. It loads cases the same way `GET /api/cases` does and
changes nothing: no database write, no audit entry, no rate limit allowance
spent, no outbound call.

## Endpoints

| Endpoint | Returns |
|---|---|
| `GET /api/export/cases` | Every case the caller can see, one line each |
| `GET /api/export/cases/{id}` | One case, one line |

Both answer `Content-Type: application/x-ndjson` and a `Content-Disposition`
attachment header (`soctriage-cases.jsonl`, `soctriage-case-<id>.jsonl`).

Access is the same as the case reads:

| Caller | `GET /api/export/cases` | `GET /api/export/cases/{id}` |
|---|---|---|
| API key (`X-API-Key`) | Every case | Any case |
| Session token (`X-Session-Token`) | Only this token's cases | This token's case; any other id is `404` |
| Neither | Empty body (`200`) | `404` |

## Example

```bash
curl -s https://<your-backend>/api/export/cases \
  -H "X-API-Key: $SOCTRIAGE_API_KEY" \
  -o soctriage-cases.jsonl
```

One line (wrapped here for reading; the file has it on one line):

```json
{"timestamp":"2026-12-13T14:02:11.120000Z","schema_version":1,"source":"soctriage",
 "case_id":"4FA22FE3","severity":"high","verdict":"malicious","status":"escalated",
 "created_at":"2026-12-13T13:40:05.871000Z","updated_at":"2026-12-13T14:02:11.120000Z",
 "ioc":"203.0.113.10","ioc_type":"ip",
 "enrichment":{"verdict":"malicious","score":83,"engines_total":11,
   "engines_by_verdict":{"clean":4,"info":3,"malicious":2,"skipped":1,"suspicious":1},
   "flagged_engines":["abuseipdb","otx","virustotal"]},
 "threat_type":"command_and_control","mitre_technique_ids":["T1071","T1571"]}
```

## Fields

| Field | Meaning |
|---|---|
| `timestamp` | The case's last change (`updated_at`). A case escalated or closed after an earlier export appears as a newer event. |
| `schema_version` | `1`. Bumped if a field is renamed or removed. |
| `source` | Always `soctriage`, for SIEM routing and parsing rules. |
| `case_id` | The case id. Use it to deduplicate: the latest line per `case_id` is the current state. |
| `severity` | `low`, `medium`, `high` or `critical`. |
| `verdict` | The enrichment verdict, or the report's when there is no enrichment; `null` if neither exists. |
| `status` | `open`, `in_progress`, `escalated` or `closed`. |
| `created_at`, `updated_at` | ISO 8601 in UTC, the same strings `GET /api/cases` returns. |
| `ioc`, `ioc_type` | The indicator the case is about. |
| `enrichment` | Summary of the ThreatScan enrichment: overall verdict and score, how many engines answered, a count per engine verdict, and the ids of engines that reported malicious or suspicious. `null` if the case has no enrichment. |
| `threat_type` | From the incident report; `null` without one. |
| `mitre_technique_ids` | ATT&CK technique ids from the incident report. |

Left out on purpose: analyst notes, the timeline, the incident report's text
and per-engine details. They are free text that an analyst or the model wrote,
and a SIEM export often lands somewhere with wider access than the case view.
`GET /api/cases/{id}` still returns all of it.

## Loading it

- Scheduled pull: call `GET /api/export/cases` with the API key on a timer and
  keep the latest line per `case_id`.
- Splunk: a monitored file or HEC raw endpoint with `KV_MODE = json` and
  `TIME_PREFIX = "timestamp":"`.
- Elastic: Filebeat or Elastic Agent with the `ndjson` parser.
- Sentinel or other tools: any custom log ingestion that accepts one JSON
  object per line.
