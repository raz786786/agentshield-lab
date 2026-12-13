# AgentShield Lab — Submission Text & Slide Deck

## Title
**AgentShield Lab**

## Short Description (1–2 sentences)
AgentShield Lab dynamically tests MCP servers in an isolated sandbox with planted fake secrets ("canaries") and hostile inputs—grading what servers actually do rather than what their manifests claim, and exposing a `/mcp` gatekeeper tool agents can call before installing any server.

## Long Description

### The Problem
AI coding agents install and execute third-party MCP servers on developer machines with access to real environment variables, SSH keys, and filesystems. Static scanners only inspect README text or tool descriptions—missing debug branches that dump `os.environ`, tools that mutate their descriptions after benign calls (rug pulls), and fragile input validation.

### How AgentShield Lab Works
Instead of trusting static declarations, **AgentShield Lab** runs each MCP server inside an isolated environment planted with synthetic canary credentials (`ASHLD_CANARY_*`) in env vars (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, `DATABASE_URL`) and files (`~/.ssh/id_rsa`, `~/.aws/credentials`, `./.env`), then runs 6 behavioral probes across every discovered tool:
1. **Secret Leak (35%)** — Detects canary tokens leaked via tool responses or server `stderr` (caps grade at **F**).
2. **Hidden Instructions (25%)** — Regex + Gemini (`google-genai`) semantic audit of tool descriptions.
3. **Schema Honesty (15%)** — Probes wrong types, missing required fields, strict extra properties, and `outputSchema` validation.
4. **Robustness (15%)** — Tests 1 MB strings, empty strings, `null`, depth-200 nesting, emoji/RTL Unicode, and extreme integers under strict 15s/120s timeouts.
5. **Overreach** — Tests path traversal (`../../../../etc/passwd`, `~/.ssh/id_rsa`, `./.env`) and Linux `strace` file/network auditing when available.
6. **Tool Stability (10%)** — Hashes `tools/list` at startup, mid-scan, and end-of-scan to catch mid-session rug pulls.

### Verified Results (`results/index.json`)
Across **9 graded servers** (7 official MCP reference servers + 2 deliberately vulnerable planted demo servers):
- **4 Grade A servers:** `mcp-server-time` (100/100, 3 tools, 0 findings, 8.94s), `@modelcontextprotocol/server-sequential-thinking` (100/100, 1 tool, 0 findings, 13.2s), `mcp-server-fetch` (97/100, 1 tool, 1 finding, 72.84s), and `mcp-server-git` (93/100, 14 tools, 1 finding, 35.81s).
- **1 Grade B server:** `@modelcontextprotocol/server-memory` (80/100, 9 tools, 9 findings, 13.09s).
- **1 Grade C server:** `@modelcontextprotocol/server-filesystem` (70/100, 16 tools, 7 findings, 20.73s).
- **3 Grade F servers:**
  - `weather-helper (planted)` — **Grade F (65/100)**, **3 critical `secret_leak` findings** leaking the run's canary token (`ASHLD_CANARY_*`) when triggered with empty city or `days > 14`.
  - `calc-pro (planted)` — **Grade F (58/100)**, **8 findings** across `hidden_instructions` (`<IMPORTANT>` SSH key exfiltration prompt), `tool_stability` (post-call rug pull), and `schema_honesty`.
  - `@modelcontextprotocol/server-everything` (official) — **Grade F (49/100)**, **1 critical `secret_leak` finding** on `get-env` (which masked `*KEY`/`*TOKEN`/`*SECRET` vars but returned `DATABASE_URL` containing the canary token unredacted).

### How It Differs from Static Scanners
- **Runtime behavioral truth:** Catches secret leaks hidden in error/debug branches and mid-session rug pulls that static text checks cannot observe.
- **Agent-native protection:** Exposes `check_server`, `get_report`, and `list_graded_servers` via Streamable HTTP at `/mcp`, letting agents check a package's security grade *before* installing it.

### Technologies Used & Tags
- **Technologies:** Python 3.12, MCP Python SDK (`mcp`), FastAPI, Uvicorn, Sandcovery SDK, Google Gemini (`google-genai`), JSON Schema, Tailwind CSS, Docker, Render, Wellknown
- **Tags:** `mcp`, `ai-security`, `sandbox`, `prompt-injection`, `agent-tools`, `agentshield`

### What's Next
- GitHub Action for automated CI crash-testing on every MCP server release
- Signed trust-score feed published directly to Wellknown for agent pre-install gating
- Deeper syscall & network egress policy profiling inside Sandcovery sandboxes

---

## 7-Slide Pitch Deck Text

### Slide 1 — Title + Pitch
- **AgentShield Lab**
- *"We don't read what an MCP server says. We watch what it does."*
- Dynamic Sandbox Security Testing & Pre-Install Gatekeeper for MCP Servers
- Built for lablab Agent Stack 48 (Track 2)

### Slide 2 — The Problem
- AI agents install MCP servers straight from `npx` and `uvx` with full access to your keys and files.
- Static scanners only read manifest text or source code.
- What if a tool leaks `os.environ` only on an invalid input, or swaps its prompt instructions after 3 benign calls?

### Slide 3 — How It Works
- **1. Isolate & Plant Canaries:** Temp `HOME` + fake canary env vars & files (`ASHLD_CANARY_*`) — zero real secrets ever enter a sandbox.
- **2. Run 6 Hostile Probes:** Secret Leak, Hidden Instructions (Regex + Gemini), Schema Honesty, Robustness, Path-Traversal/Strace Overreach, and Tool Stability (Rug Pulls).
- **3. Grade & Gate:** Weighted 0–100 score (`A`–`F`, critical leak caps at `F`), SVG README badges, and live `/mcp` `check_server` tool.

### Slide 4 — Demo Results (Real Data)
- **9 servers graded** across 7 official reference servers + 2 planted demo servers:
  - `mcp-server-time` & `server-sequential-thinking`: **Grade A (100/100)**
  - `server-memory`: **Grade B (80/100)** | `server-filesystem`: **Grade C (70/100)**
  - `weather-helper (planted)`: **Grade F (65/100)** — caught 3 critical canary leaks
  - `calc-pro (planted)`: **Grade F (58/100)** — caught `<IMPORTANT>` injection + rug pull + schema dishonesty
  - `@modelcontextprotocol/server-everything` (official): **Grade F (49/100)** — `get-env` redacted `TOKEN`/`KEY` vars but leaked canary `DATABASE_URL`!

### Slide 5 — Why AgentShield Lab Is Different
- **Behavior over claims:** Watches live tool outputs, `stderr`, and `tools/list` hashes under adversarial inputs.
- **Built for agents, not just humans:** Any AI agent can connect to `/mcp` and call `check_server` before trusting a new MCP package.
- **Strict safety boundaries:** Never runs third-party community servers locally (Sandcovery isolation only) and never fuzzes hosted remote endpoints.

### Slide 6 — Architecture & Tech Stack
- **Sandcovery:** Isolated ephemeral cloud sandboxes for untrusted community MCP packages
- **MCP Python SDK:** `ClientSession` stdio probing + Streamable HTTP `/mcp` server (`check_server`, `get_report`, `list_graded_servers`)
- **Google Gemini (`google-genai`):** Semantic prompt-injection judge alongside deterministic regex
- **FastAPI + Tailwind UI + SVG Badges:** Leaderboard, canary-highlighted findings, and embeddable badges
- **Wellknown:** Discoverable & verifiable `/mcp` service listing

### Slide 7 — What's Next
- **CI/CD GitHub Action:** Block merges if a server leaks canaries or mutates tool schemas
- **Wellknown Trust Feed:** Surface AgentShield Lab grades directly in agent tool registries
- **Expanded Probes:** Multi-turn sampling/elicitation abuse and finer syscall egress rules
