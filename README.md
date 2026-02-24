# AgentGuard

**Security scanner for AI agent deployments.** Finds attack paths, scores risk, maps compliance gaps.

```
$ agentguard scan --all

  Container                            Grade  Score  Worst Attack Path
  ───────────────────────────────────  ─────  ─────  ──────────────────────────────
  n8n-worker                               D  47/100  DATA EXFILTRATION
  langchain-api                            C  35/100  DATA EXFILTRATION
  ollama                                   C  27/100  LATERAL MOVEMENT
  crewai-pipeline                          B  12/100  RESOURCE ABUSE

  Fleet: 12 containers  |  A: 4  B: 2  C: 3  D: 2  F: 1
  Findings: 48 total  |  0 critical  |  8 high

  ┌─────────────────────────────────────────────┐
  │  Fleet Grade: C  (28/100)                   │
  └─────────────────────────────────────────────┘
```

## What It Does

AgentGuard inspects your Docker containers and evaluates them for security issues specific to AI agent deployments:

- **Secrets exposure** — API keys (OpenAI, Anthropic, AWS, etc.) visible in container environment
- **Network exposure** — Ports bound to 0.0.0.0 instead of localhost
- **Risky volume mounts** — Docker socket, /proc, /home directory access
- **Privilege escalation** — Running as root, dangerous Linux capabilities, privileged mode
- **Resource limits** — Missing memory/CPU/PID limits (runaway agent protection)
- **Autonomy controls** — Infinite restart policies on autonomous agents
- **Audit trail** — Missing log rotation, no health checks
- **EU AI Act mapping** — Which findings map to which regulatory articles

### Attack Graph Scoring

Unlike checklist-based scanners, AgentGuard scores risk using **attack graph analysis**. Each container gets a score based on the actual exploit paths available to an attacker who gains code execution inside it:

| Target | What It Means |
|--------|--------------|
| HOST COMPROMISE | Attacker escapes container, controls the host |
| DATA EXFILTRATION | Attacker accesses credentials or sensitive data |
| LATERAL MOVEMENT | Attacker reaches other containers or services |
| PERSISTENCE | Attacker maintains access across restarts |
| RESOURCE ABUSE | Attacker consumes unbounded host resources |

No arbitrary severity weights. If there's no path to a target, it doesn't count.

## Install

```bash
pip install agentguard
```

Requires Python 3.10+ and Docker CLI access.

## Usage

```bash
# Scan containers matching AI agent patterns (default)
agentguard scan

# Scan ALL running containers
agentguard scan --all

# Scan specific containers
agentguard scan --containers langchain-api,ollama,n8n-worker

# Output JSON (for CI/CD pipelines)
agentguard scan --all --format json

# Save report to file
agentguard scan --all --output report.md

# Quick grade only (returns A-F, sets exit code)
agentguard grade --all
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Grade A, B, or C |
| 1 | Grade D |
| 2 | Grade F |

Use in CI: `agentguard grade --all || echo "Fleet security grade too low"`

### Agent Detection

By default, `agentguard scan` (without `--all`) only scans containers whose name or image matches common AI agent patterns:

`agent`, `llm`, `gpt`, `claude`, `ollama`, `langchain`, `crewai`, `autogen`, `openai`, `anthropic`, `whisper`, `rag`, `vector`, `embedding`, `pipeline`, `worker`, `scheduler`, `enrichment`, `analyst`, `bot`, `assistant`, `copilot`

Use `--all` to scan everything.

## How It Works

1. **Discovery** — Lists running Docker containers, filters to AI agents
2. **Inspection** — Runs `docker inspect` on each container
3. **Checks** — 10 security checks evaluate configuration
4. **Properties** — Extracts security-relevant facts (has_secrets, running_as_root, docker_socket, etc.)
5. **Attack Graph** — Maps properties to exploit paths using predefined rules
6. **Scoring** — Sums the worst path to each reachable target
7. **Report** — Generates markdown or JSON with findings, remediation, and compliance mapping

No network calls. No API keys. No telemetry. Everything runs locally against your Docker daemon.

## EU AI Act Compliance

AgentGuard maps findings to EU AI Act articles (enforcement begins August 2, 2026):

| Article | What AgentGuard Checks |
|---------|----------------------|
| Article 10 — Data governance | Secrets in environment, data access controls |
| Article 12 — Record-keeping | Audit trail, log rotation |
| Article 14 — Human oversight | Restart policies, autonomy controls |
| Article 15 — Cybersecurity | Resource limits, privilege escalation, network exposure |

This is not legal advice. Use the findings as input to your compliance process.

## Requirements

- Python 3.10+
- Docker CLI (`docker` command available)
- Access to Docker daemon (user in `docker` group or root)
- Linux or macOS (Windows with WSL2 works)

## Development

```bash
git clone https://github.com/darkorphan/agentguard.git
cd agentguard
pip install -e .
agentguard scan --all
```

## License

MIT — use it however you want.

Built by [Dark Orphan Research](https://darkorphan.com).
