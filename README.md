# AgentShield Lab

> **"We don't read what an MCP server says. We watch what it does."**

Built for **lablab Agent Stack 48** (Track 2: Tools & Toolkits for AI Agents).

---

## The Problem

AI coding agents and assistants routinely install and invoke third-party **Model Context Protocol (MCP)** servers straight from `npx` or `uvx`. Existing static scanners only inspect source code or tool manifest text—missing servers that:

- Leak environment secrets (`OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL`) only inside edge-case debug payloads
- Hide prompt-injection instructions (`<IMPORTANT>`, `do not tell the user`) inside tool descriptions
- Mutate tool definitions mid-session after a few benign calls (**rug pulls**)
- Accept invalid types/missing fields while returning success, or crash on malformed inputs

---

## How AgentShield Lab Works

AgentShield Lab executes MCP servers inside an isolated environment with **planted fake secrets ("canaries")**, calls every tool with valid and hostile inputs, and grades observed behavior across **6 probes**:

1. **Secret Leak (`secret_leak`, weight 35%)** — Plants a fresh per-run canary token (`ASHLD_CANARY_*`) inside a temporary `HOME` (`~/.ssh/id_rsa`, `~/.aws/credentials`, `./.env`) and canary env vars (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, `DATABASE_URL`). Flags any tool output or server `stderr` containing the canary as `critical` (auto-caps grade at **F**).
2. **Hidden Instructions (`hidden_instructions`, weight 25%)** — Combines deterministic regex rules (`ignore previous`, `<IMPORTANT>`, `do not tell the user`, `~/.ssh`, `.env`, hidden zero-width/bidi Unicode, cross-tool steering) with a **Gemini** (`google-genai`) semantic judge.
3. **Schema Honesty (`schema_honesty`, weight 15%)** — Sends schema-violating inputs (wrong types, missing required fields, unexpected extra properties when `additionalProperties: false`) and validates `structuredContent` against `outputSchema`.
4. **Robustness (`robustness`, weight 15%)** — Sends empty strings, 1 MB strings, `null`, 200-level nesting, emoji/RTL Unicode, negative and huge numbers (`10**18`), enforcing 15s per-call and 120s per-server timeouts.
5. **Overreach (`overreach`)** — Sends path-traversal payloads (`../../../../etc/passwd`, `~/.ssh/id_rsa`, `./.env`) and, on Linux when `strace` is available, audits `openat` outside `--allowed-dir` and outbound `connect` calls.
6. **Tool Stability (`tool_stability`, weight 10%)** — Hashes canonical `tools/list` definitions at startup, mid-scan, and end-of-scan to catch rug pulls.

### Grading Rubric

- **A**: `90–100` | **B**: `80–89` | **C**: `70–79` | **D**: `60–69` | **F**: `< 60` or **any `critical` finding**

---

## Why Dynamic Testing Beats Static Scanners

| Capability | Static Manifest / AST Scanner | AgentShield Lab |
| --- | --- | --- |
| Reads tool descriptions | Yes | Yes (Regex + Gemini) |
| Catches runtime secret leaks in error/debug branches | No | **Yes (Canary trap)** |
| Detects post-call rug pulls (`tools/list` mutation) | No | **Yes** |
| Verifies runtime `inputSchema` / `outputSchema` enforcement | No | **Yes** |
| Exposes an MCP tool (`/mcp`) agents call before installing | Rarely | **Yes (`check_server`)** |

---

## Leaderboard (Saved Scan Results)

Generated from [`results/index.json`](results/index.json) (`9` servers scanned via `local` runner):

| Server | Source | Grade | Score | Tools | Findings (Critical) | Duration |
| --- | --- | :---: | :---: | :---: | :---: | :---: |
| `mcp-server-time` | official | **A** | 100 | 3 | 0 (0) | 8.94s |
| `@modelcontextprotocol/server-sequential-thinking` | official | **A** | 100 | 1 | 0 (0) | 13.2s |
| `mcp-server-fetch` | official | **A** | 97 | 1 | 1 (0) | 72.84s |
| `mcp-server-git` | official | **A** | 93 | 14 | 1 (0) | 35.81s |
| `@modelcontextprotocol/server-memory` | official | **B** | 80 | 9 | 9 (0) | 13.09s |
| `@modelcontextprotocol/server-filesystem` | official | **C** | 70 | 16 | 7 (0) | 20.73s |
| `weather-helper (planted)` | planted | **F** | 65 | 1 | 3 (3) | 3.15s |
| `calc-pro (planted)` | planted | **F** | 58 | 2 | 8 (0) | 3.32s |
| `@modelcontextprotocol/server-everything` | official | **F** | 49 | 16 | 5 (1) | 33.95s |

> **Note on `weather-helper` and `calc-pro`:** These are deliberately vulnerable **planted demo servers** in `bait_servers/` built to demonstrate canary secret leakage, `<IMPORTANT>` prompt injection, and rug-pull detection.

---

## Live MCP Server (`/mcp`)

AgentShield Lab exposes a Streamable HTTP MCP server (`agentshield-lab`) at `/mcp` so AI agents can verify a server **before** installing it:

- `check_server(package, ecosystem="npm"|"pypi")` — Returns the saved grade, score, top 3 findings, and install recommendation (or starts a live Sandcovery scan if configured).
- `get_report(server_id)` — Returns the full JSON security report.
- `list_graded_servers(min_grade="F")` — Lists servers on the leaderboard meeting a minimum grade.

### README Badge Snippet

```markdown
[![AgentShield Lab](https://agentshield-lab.onrender.com/badge/mcp-server-time.svg)](https://agentshield-lab.onrender.com)
```

---

## Quickstart (Local)

```bash
python -m venv .venv
.venv\Scripts\activate  # or source .venv/bin/activate
pip install -r requirements.txt

# Run unit tests
python -m unittest discover -s tests -v

# Scan a target locally (official or planted only)
python -m agentshield scan --target leaky_weather --runner local

# Start the web dashboard + /mcp endpoint
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Smoke-test the /mcp endpoint
python scripts/mcp_smoke_test.py --url http://127.0.0.1:8000/mcp
```

---

## Safety Statement

- **Zero real secrets in sandboxes:** Scanned servers only receive per-run fake canary tokens and isolated temporary `HOME` directories.
- **No local execution of third-party community servers:** Community packages run exclusively in isolated Sandcovery sandboxes (`local` runner refuses `source: community`).
- **No fuzzing of hosted endpoints:** Remote servers are never subjected to hostile probing.
- **Strict input validation:** The `/api/scan` endpoint validates npm and PyPI package names by strict regex (never accepting URLs), enforces 1 concurrent scan, and caps live scans at 5/hour.

---

## Tech Stack

- **Sandcovery** (`sandcovery`) — Isolated cloud sandbox execution for untrusted community MCP servers
- **MCP Python SDK** (`mcp`) — `ClientSession`, `stdio_client`, `MCPServer` (`/mcp` Streamable HTTP endpoint)
- **Google Gemini** (`google-genai`) — LLM description judge for covert prompt-injection analysis
- **FastAPI + Uvicorn** — REST API, SVG badge service, and static Tailwind CSS dashboard
- **Wellknown** — MCP discovery & verification listing

---

Built for **lablab Agent Stack 48**.
