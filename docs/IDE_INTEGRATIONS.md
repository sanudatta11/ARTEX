# Using ARTEX with Codex, Cursor, and Antigravity

ARTEX supports two cleanly separated integration layers:

| Layer | Supported? | How it works |
| --- | --- | --- |
| **Control layer** (drive ARTEX *from* Codex CLI, Cursor, or Antigravity using your subscription) | **Yes** | Connect the IDE/CLI to ARTEX's stdio MCP server (`artex-mcp-server`). Create tasks, inspect coverage/frontier, review findings, trigger retests, and pull reports without any extra LLM API key. |
| **Execution layer** (ARTEX's own planner/worker engine calling an LLM) | **API key required** | ARTEX's backend engine (`agent/provider.go`) calls an official HTTP LLM API (`openai`, `openai-responses`, `anthropic`, `openuncensored`, `aimlapi`, `gemini`, `bedrock-gateway`, or local `ollama`). |

> **Why subscription-token proxies are not supported:** Personal ChatGPT/Codex, Cursor, and Antigravity subscriptions do not expose public OpenAI/Anthropic-compatible endpoints for third-party autonomous engines. Unofficial wrappers that scrape or replay internal session tokens violate Terms of Service and create credential-leakage risk inside ARTEX's worker/egress boundary.
>
> Eligible **ChatGPT Pro / Business** subscribers receive matching **OpenAI API credits** as a separate API organization; export that `OPENAI_API_KEY` and use `--provider openai` or `--provider openai-responses` below.

---

## 1. Build `artex-mcp-server`

```bash
make mcp-build
# or:
go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
```

Make sure a running ARTEX server is reachable at `ARTEX_URL` (e.g. `http://127.0.0.1:8787`) and you have an operator JWT in `ARTEX_TOKEN`.

---

## 2. Connect Your IDE / CLI via MCP

Replace `/path/to/ARTEX/artex-mcp-server` with the absolute path to the built binary.

### OpenAI Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.artex]
command = "/path/to/ARTEX/artex-mcp-server"
args = []

[mcp_servers.artex.env]
ARTEX_URL = "http://127.0.0.1:8787"
ARTEX_TOKEN = "your-operator-jwt"
```

### Cursor (`~/.cursor/mcp.json` or `.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "artex": {
      "command": "/path/to/ARTEX/artex-mcp-server",
      "env": {
        "ARTEX_URL": "http://127.0.0.1:8787",
        "ARTEX_TOKEN": "your-operator-jwt"
      }
    }
  }
}
```

### Google Antigravity (`~/.gemini/config/mcp_config.json`)

```json
{
  "mcpServers": {
    "artex": {
      "command": "/path/to/ARTEX/artex-mcp-server",
      "env": {
        "ARTEX_URL": "http://127.0.0.1:8787",
        "ARTEX_TOKEN": "your-operator-jwt"
      }
    }
  }
}
```

After saving, reload/restart MCP in your client (e.g. run `/mcp` in Antigravity CLI) and invoke `artex_health` to confirm connectivity. See [MCP_SERVER.md](MCP_SERVER.md) for the full tool list and security boundaries (Turbo defaults to `false`, no approval-decision tools, redirects refused).

---

## 3. Backend Engine Providers via `artex run`

Once `artex` is running, select any built-in provider preset (or mix them for worker rotation):

```bash
# OpenAI API (or ChatGPT Pro/Business bundled API credits)
export OPENAI_API_KEY=sk-...
./artex run example.com --provider openai --wait
./artex run example.com --provider openai-responses --wait

# Google Gemini (OpenAI-compatible endpoint)
export GEMINI_API_KEY=...
./artex run example.com --provider gemini --wait

# OpenUncensored / AI/ML API
export OPENUNCENSORED_API_KEY=ou-...
./artex run example.com --provider openuncensored --wait

export AIMLAPI_API_KEY=...
./artex run example.com --provider aimlapi --wait

# Multi-provider worker rotation (auto-enables llm_rotate: true)
./artex run example.com --provider openai,aimlapi --wait
```

All presets reuse an existing server profile with the same name without needing the env var again, and support `--model <id>` when a single `--provider` is selected. See [CLI.md](CLI.md) for every flag and exit code.
