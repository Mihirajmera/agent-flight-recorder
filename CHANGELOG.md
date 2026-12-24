# Changelog

## 0.3.0 (2026-12-08)

OSCAL output that a GRC tool can follow, not just parse:

- `oscal/assessment-plan.json` is written next to the results, and `import-ap` points to it instead of `#`. No system security plan exists for a log review, so `import-ssp` points to a scope note in the plan's back matter that says so.
- Each agent named in the log is a component in `local-definitions`, and the observation lists them as its subjects. Before, the observation had no subject.
- Reviewed controls link to the NIST SP 800-53 Rev. 5 OSCAL catalog. Findings target the control's assessment objective (`au-9_obj`) instead of the control ID.
- A test checks that every reference in both files resolves.
- The sample log is regenerated, so its head hash changed again (the recorder version is in the first entry).

## 0.2.1 (2026-12-07)

- `afr report`: AFR-01 now reports sessions that have a `session-start` but no `session-end` (medium). A log cut off at the end still verifies, because nothing in it was forged; this finding makes the missing end visible even without an anchor. A session that is still running, or a proxy that was killed, shows the same finding, so an anchor remains the way to tell them apart.
- The sample log is regenerated, so its head hash changed (the recorder version is in the first entry).

## 0.2.0 (2026-11-11)

- First release on PyPI, as `multiagent-flight-recorder`: `agent-flight-recorder` and `mcp-flight-recorder` were already taken. The repository, the `agent_flight_recorder` import and the `afr` / `agent-flight-recorder` commands keep their names.
- `afr proxy --http-upstream URL`: puts a remote MCP server (Streamable HTTP) behind the same policy, approvals and log. JSON and SSE responses are both recorded. Request headers are forwarded but never logged, the upstream URL is logged without its query string, the proxy listens only on loopback and rejects non-local `Origin` headers, and it does not follow redirects (#6).

## 0.1.0 (2026-10-26)

First release.

- `afr proxy`: wraps any stdio MCP server and applies a YAML policy to every `tools/call`. The policy can allow, deny, or require approval, with first-match rules on tool name patterns, server and argument regexes. It fails closed if the call can't be recorded.
- Approvals bound to the exact call (server, tool, arguments), with an expiry, single use, and the approver recorded in the log (`afr pending`, `afr approve`).
- Tamper-evident log: SHA-256 hash chain, optional Ed25519 signature on every entry, a cross-process lock so the proxy and approvers share one chain, and anchors to detect truncation (`afr keygen`, `afr verify`).
- `afr report`: seven controls (AFR-01 to AFR-07) re-performed from the log and mapped to NIST SP 800-53, SOC 2, ISO/IEC 42001 and the EU AI Act. Outputs a reviewer report, a CSV of calls, hashed evidence JSON and OSCAL 1.1.2 assessment results, reproducible with `SOURCE_DATE_EPOCH`. Supports `--fail-on` for CI gates.
- Tool definition drift: description and schema hashes recorded on every `tools/list`, with changes flagged.
- `afr demo`: a signed sample session, its evidence, and a tampered copy that verification rejects.
