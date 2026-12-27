# ARTEX credential safety review

Reviewed 2026-12-27 at 6a52821d. The Go build, CLI package tests, web type check and 24 i18n tests passed. These checks establish compatibility only. No live task or exposure of real credentials was observed.

## Evidence and decision

The Makefile attack target uses the Go CLI. In internal/artexcli/client.go, apiErrorMessage normalizes whitespace and clips at 1024 bytes before doRaw replaces known credentials. An echoed token crossing that boundary leaves a prefix. Unknown response secrets also survive. URL parsing can report the original input before the client exists. The two existing login and token tests cover complete literal echoes. run.go prints failures to stderr and collects optional request failures as warnings, so the shared client is the point to fix.

[OWASP Logging Cheat Sheet, lines 388–394](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude) (consulted 2026-12-27) lists “Access tokens” and “Authentication passwords” among data to exclude or protect. [MITRE CWE-209](https://cwe.mitre.org/data/definitions/209.html) (consulted 2026-12-27) classifies sensitive information in error messages as a weakness. These are design references. No third-party code was copied.

## Priorities

Estimates are engineering judgments.

| Rank | Option | Impact | Effort | Risk |
|---|---|---|---|---|
| 1 | Use local CLI failure messages with numeric status and offline regression tests | High for CI logs | Low | Less debugging detail |
| 2 | Separate sanitized HAR sharing from full capture export | High for shared captures | Medium | Loss of fidelity in traffic/har.go and web import/export workflows |
| 3 | Filter successful task and report output | Depends on distribution | High | Changes the evidence operators receive |

Implement 1. Moving replacement ahead of clipping alone still exposes unknown credentials. Defer 2 and 3 pending explicit export contracts. Planner and worker frontier summaries (agent/coverage_frontier.go), clean-room retests (docs/clean-room-retest.md), report/findings.go and the server traffic routes have separate data paths. This change makes no claim about their confidentiality or task success rates.
