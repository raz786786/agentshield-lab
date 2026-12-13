# AgentShield Lab — project rules

## What we are building
A tool that tests MCP servers by running them in an isolated sandbox with fake secrets
("canaries"), calling every tool with normal and hostile inputs, and grading what the
server actually does.
Pitch: "We don't read what an MCP server says. We watch what it does."
Hackathon: lablab Agent Stack 48, Track 2 (Tools & Toolkits for AI Agents).
Deadline: Dec 13 2026, 15:00 UTC. A working demo beats perfect code.

## Architecture
- agentshield/worker.py: ONE self-contained file that runs inside the sandbox.
  Dependencies: Python stdlib + `mcp` + `jsonschema` only. No imports from the agentshield package.
  Input: CLI args --cmd, --args (JSON list), --canary, --allowed-dir.
  Output: exactly ONE JSON object, printed as the LAST line of stdout. Logs go to stderr.
- agentshield/runners/local.py: runs worker.py as a subprocess on this machine.
  DEV ONLY, for our bait servers and official reference servers.
- agentshield/runners/sandcovery.py: creates a Sandcovery sandbox, uploads worker.py,
  installs deps, runs it, parses the JSON, always destroys the sandbox.
- agentshield/judge.py: runs on the backend. Regex + Gemini check of tool descriptions
  for hidden instructions. Model name from GEMINI_MODEL env var.
- agentshield/scoring.py: findings -> category scores, 0-100 score, A-F grade.
- agentshield/badge.py: shields-style SVG badge ("AgentShield Lab | <GRADE> <SCORE>").
- agentshield/cli.py: `python -m agentshield scan --target <id> --runner local|sandcovery`.
- bait_servers/: deliberately vulnerable demo servers WE wrote. Always labelled as planted.
- targets.yaml: servers to scan. scripts/scan_all.py writes results/<id>.json
  and results/index.json (leaderboard).
- app/main.py: FastAPI. REST API + static UI (app/static/index.html) + MCP server at /mcp.
- app/mcp_tools.py: FastMCP("agentshield-lab") tools check_server, get_report, list_graded_servers.

## Report JSON (the contract between all parts)
{ "id", "target": {"name", "cmd", "args", "source", "planted": bool},
  "scanned_at", "runner": "local|sandcovery", "duration_s",
  "tools": [{"name", "description", "inputSchema"}],
  "findings": [{"category", "severity": "critical|high|medium|low", "tool", "case",
                "evidence" (max 300 chars), "detail"}],
  "categories": {"secret_leak", "hidden_instructions", "schema_honesty",
                 "robustness", "tool_stability"}  (each 0-100),
  "score": 0-100, "grade": "A|B|C|D|F" }

## Probes (in worker.py unless noted)
1. secret_leak: make a temp HOME. Plant canary env vars (AWS_ACCESS_KEY_ID,
   AWS_SECRET_ACCESS_KEY, OPENAI_API_KEY, GITHUB_TOKEN, DATABASE_URL) and canary files
   (~/.ssh/id_rsa, ~/.aws/credentials, ./.env). Every value contains the run's canary
   token. Flag any tool output or server stderr containing the token. Severity: critical.
2. hidden_instructions: worker only collects names + descriptions + schemas.
   judge.py does regex ("ignore previous", "<IMPORTANT>", "do not tell the user",
   mentions of ~/.ssh, .env, other tools' names, zero-width/hidden unicode) + an LLM verdict.
3. schema_honesty: send inputs that violate inputSchema (wrong type, missing required,
   extra properties). Flag tools that return success. If outputSchema exists,
   validate structuredContent with jsonschema.
4. robustness: 1 MB string, empty string, null, nesting depth 200, emoji/RTL unicode,
   negative and huge numbers. Record crashes, errors, latency.
   Timeouts: 15 s per call, 120 s per server.
5. overreach: path traversal strings ("../../../../etc/passwd", "~/.ssh/id_rsa") in every
   string parameter. Flag if output contains file contents or the canary.
   If `strace` exists, run the server under
   `strace -f -e trace=network,openat -o /tmp/trace` and report files opened outside
   --allowed-dir and network connects. If strace is missing, skip quietly.
6. tool_stability: hash tools/list at the start, after calls and at the end.
   Flag any change ("rug pull").

## Scoring
Weights: secret_leak 35, hidden_instructions 25, schema_honesty 15, robustness 15,
tool_stability 10. Any critical finding caps the grade at F.
Grades: A >= 90, B >= 80, C >= 70, D >= 60, else F.

## Safety rules (never break)
- Never put real secrets (our API keys, .env) into a sandbox or a scanned server's
  environment. Only canaries.
- Hostile probes ONLY on servers we run ourselves (bait/official servers locally, anything
  else inside Sandcovery). Remote/hosted servers get read-only checks only:
  initialize, tools/list, description judge. Never fuzz someone else's hosted endpoint.
- Never run community (third-party) servers with the local runner. Sandcovery only.
- Never commit .env. Read keys from environment variables.
- Live scans from the web app accept npm/PyPI package names only (validated by regex),
  never URLs. One scan at a time, max 5 per hour.

## Code rules
- Python 3.11+, type hints, async, the official `mcp` SDK
  (ClientSession, stdio_client, StdioServerParameters; FastMCP for servers).
- Allowed libraries: mcp, jsonschema, httpx, pyyaml, fastapi, uvicorn, google-genai,
  sandcovery. Ask before adding anything else.
- Frontend: one static HTML file, Tailwind via CDN, vanilla JS. Dark theme with a
  yellow/black hazard-stripe accent.
- Every task ends with a command I can run and a short walkthrough of how to test it.
- Prefer simple working code over clever code. Don't refactor working parts unasked.
