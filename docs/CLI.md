# Run ARTEX from the CLI (`artex run`)

`artex run` is a subcommand of the existing `artex` binary. It creates a task on a
running ARTEX server over the authenticated HTTP API and, optionally, waits for the
task to finish and summarizes its findings, coverage frontier, and report.

```text
artex run <target> [flags]
```

`<target>` is a domain (`example.com`), an IP address or `host:port`, or a full
`http://`/`https://` URL. A bare domain becomes `https://<domain>`; a bare IP or
`localhost` becomes `http://`; an explicit `:port` selects the scheme matching the
server's own target parsing. Wildcards, embedded URL credentials, and targets with
spaces are rejected.

Flags may appear before or after the target.

## AIM and the default broad run

- **With `--aim "<goal>"`**: the default task mode is `goal`. The task goal is built
  with the target first (so the server seeds the initial exact-host operator scope from
  it) followed by the AIM verbatim and evidence instructions.
- **Without `--aim`**: the default task mode is `coverage`. The goal asks for coverage
  of all open areas, possibilities, and attack vectors, and the task carries the union
  of ARTEX's `web_api`, `auth_access`, and `recon_surface` risk classes:
  `route_discovery`, `authn_authz`, `idor_bola`, `injection`, `ssrf`,
  `business_logic`, `misconfig`, `authn_bypass`, `session_mgmt`,
  `privilege_escalation`, `csrf_cors`, `subdomain_asset`, `port_service`, and
  `js_static_secrets`.

Use `--mode goal|coverage|ctf` to override the default (for example `ctf` for an owned
lab target; see [ctf-mode.md](ctf-mode.md)). `--profile web_api|auth_access|recon_surface|android_apk|broad`
selects a coverage profile; it is only valid in coverage mode. `broad` is the default.

## Flags

| Flag | Description |
| --- | --- |
| `--aim <text>` | Task goal/objective. Omit for broad coverage. |
| `--mode auto\|goal\|coverage\|ctf` | Task mode. Default `auto`: `goal` with `--aim`, `coverage` without. |
| `--profile <name>` | Coverage profile (`web_api`, `auth_access`, `recon_surface`, `android_apk`, `broad`). Requires coverage mode. |
| `--name <text>` | Optional task name. |
| `--description <text>` | Optional task description (default: `ARTEX CLI run against <target>`). |
| `--timeout <seconds>` | Task timeout; `0` uses the server default. |
| `--wait` | Poll the task until it reaches `done`, `failed`, or `timeout`, then summarize. |
| `--wait-timeout <duration>` | Maximum time to wait with `--wait`; `0` waits without a client-side limit. |
| `--poll <duration>` | Poll interval with `--wait` (default `5s`). |
| `--report` | Fetch and print the Markdown report after waiting (implies `--wait`). |
| `--json` | Print machine-readable JSON. Without `--wait`, this is the created task; with `--wait`, it is the task summary with findings, frontier, outcome, and report. |
| `--fail-on <severity>` | Exit `3` if any non-dismissed finding meets or exceeds `critical`, `high`, `medium`, or `low` (ignores `false_positive`, `duplicate`, and `ignored`; implies `--wait`). |
| `--sarif-out <path>` | Write the task-scoped SARIF v2.1.0 report atomically (`0600`) after waiting, even when `--fail-on` exits `3` (implies `--wait`). |
| `--provider <list>` | LLM provider preset(s) or saved profile name(s), comma-separated (`openuncensored`/`ou`, `aimlapi`/`aiml`). Reuses existing profiles or auto-creates missing presets from env vars. |
| `--model <id>` | Optional model override when using a single `--provider`. |
| `--rotate` | Enable multi-LLM worker rotation (automatically enabled when multiple `--provider` values are supplied). |
| `--env-file <path>` | Load allowlisted ARTEX and LLM keys from a `.env` file without evaluating shell code (default: `ARTEX_ENV_FILE` or `./.env` if present; exported env vars always win). |
| `-i`, `--interactive` | Guided interactive prompt for target, AIM/goal, provider preset, wait/report, `--fail-on`, and `--sarif-out` (also activates automatically with no target on a TTY). |
| `--dry-run` | Print the task creation JSON payload without contacting the server. |
| `--url <url>` | ARTEX server URL (default `http://127.0.0.1:8787` or `ARTEX_URL`). |
| `--token <jwt>` | Bearer token (prefer `ARTEX_TOKEN`; a flag is visible in the process list). |
| `--username <name>` | Login username (default `ARTEX` or `ARTEX_USERNAME`). |
| `--password <password>` | Login password used when no token is set (prefer `ARTEX_PASSWORD`; a flag is visible in the process list). |

## Environment and authentication

| Variable | Description |
| --- | --- |
| `ARTEX_URL` | Server base URL, e.g. `http://127.0.0.1:8787`. Credentials embedded in the URL are rejected. |
| `ARTEX_TOKEN` | Bearer token. When set, it is used directly. |
| `ARTEX_USERNAME` | Login username when no token is set (default `ARTEX`). |
| `ARTEX_PASSWORD` | Login password. When no token is set, the CLI calls `POST /api/auth/login` and uses the returned token. |

Prefer environment variables over `--token`/`--password` so credentials do not appear
in process listings. Tokens and passwords are redacted from error output, and HTTP
redirects are refused so a bearer token cannot be forwarded to another origin.

## Examples

```bash
# Interactive guided wizard (also launches automatically when no target is passed in a terminal)
./artex run -i

# Full open-surface coverage (no AIM); create the task and return its id
ARTEX_TOKEN="$TOKEN" ./artex run example.com

# Same, wait for completion and print findings, frontier, and the Markdown report
ARTEX_TOKEN="$TOKEN" ./artex run example.com --wait --report

# Targeted AIM
ARTEX_TOKEN="$TOKEN" ./artex run https://app.example.com \
  --aim "Find IDOR in the billing endpoints and prove it with evidence" --wait

# Log in with the admin password instead of a token
ARTEX_URL=http://127.0.0.1:8787 ARTEX_PASSWORD="$PASSWORD" \
  ./artex run 192.0.2.10:8080 --json

# Inspect the payload without contacting the server
./artex run example.com --dry-run

# CI gate: export SARIF for Code Scanning and exit 3 on high/critical findings
ARTEX_TOKEN="$TOKEN" ./artex run example.com --fail-on high --sarif-out results.sarif

# Select OpenUncensored or AI/ML API (or rotate across both) directly from the CLI
OPENUNCENSORED_API_KEY="$OU_KEY" ./artex run example.com --provider openuncensored --wait
AIMLAPI_API_KEY="$AIML_KEY" ./artex run example.com --provider aimlapi --wait
./artex run example.com --provider openuncensored,aimlapi --wait
```

When waiting, progress lines go to stderr; the final summary (or JSON) goes to stdout.

For HTTP errors, the CLI keeps the status code and replaces the body with
`[REDACTED]`. This also applies to optional request warnings. Redirects remain
blocked. Malformed server URLs and JSON decoding errors use generic messages.
Network failures use local messages because malformed redirect headers can
appear in raw transport errors. Check access-controlled server logs for more
detail. Protect successful task output and reports separately.

## Start with OpenUncensored and run an attack through Make

OpenUncensored is OpenAI-compatible. Put the key in the environment or in a local
`.env` file; `make up-openuncensored` maps it to `OPENAI_API_KEY` and sets
`ARTEX_LLM_PROVIDER=openai`, `ARTEX_LLM_BASE_URL=https://api.openuncensored.com/v1`
and `ARTEX_LLM_MODEL` (default `deepseek-v4.1-flash-1214-uncensored`). The key is never
echoed by the Makefile.

```bash
# Either export it ...
export OPENUNCENSORED_API_KEY=ou-...     # or OU_API_KEY
# ... or add OPENUNCENSORED_API_KEY=ou-... to .env

# Start PostgreSQL 16, the backend (:8787), proxy (:8788) and UI (:3000)
make up-openuncensored

# First start only: open http://localhost:3000/setup, enter the setup token printed
# on the server console, and set an operator password (at least 12 characters).

# Run a complete attack: waits for the task, then prints findings, coverage frontier,
# outcome and the Markdown report (progress goes to stderr)
export ARTEX_PASSWORD='...'              # or ARTEX_TOKEN; ARTEX_USERNAME defaults to ARTEX
make attack TARGET=example.com
make attack TARGET=example.com AIM="Find IDOR in billing endpoints"
make attack TARGET=example.com WAIT=0 REPORT=0   # create only / skip report
```

`make cli` creates a task without waiting by default (pass `WAIT=1 REPORT=1` to follow
it); `make attack` always waits and includes the report unless disabled with `WAIT=0` or
`REPORT=0`. Both read `ARTEX_URL`, `ARTEX_TOKEN`, `ARTEX_USERNAME` and `ARTEX_PASSWORD`
from the environment or selected `.env` lines (exported values win).

To use **AI/ML API** instead of OpenUncensored, set `AIMLAPI_API_KEY` (or `AIMLAPI_KEY`)
and run `make up-aimlapi`. It maps the key to `OPENAI_API_KEY` and configures
`ARTEX_LLM_PROVIDER=openai`, `ARTEX_LLM_BASE_URL=https://api.aimlapi.com/v1`, and
`ARTEX_LLM_MODEL=aimlapi/deepseek-v4.1-flash-1214-uncensored` (override with
`AIMLAPI_BASE_URL` or `AIMLAPI_MODEL`).

Other Make targets:
`make status`, `make down`, `make help`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Task created (or finished with `done` when `--wait` is set). |
| `1` | Request, authentication, or wait error; a waited task ended `failed`/`timeout`; or `--wait-timeout` elapsed. |
| `2` | Invalid arguments or target. |
| `3` | Task finished with `done`, but a non-dismissed finding met or exceeded `--fail-on`. |
| `130` | Interrupted while waiting (the task keeps running on the server). |

The CLI does not bypass server security boundaries: task scope, target gate,
intercept rules, egress policy, and approvals remain enforced by ARTEX.
