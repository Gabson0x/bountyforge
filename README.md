  
<h1 align="center">🛡️ BountyForge</h1>

<p align="center">
  <em>All-round bug bounty &amp; security-audit skill — parallelized agents for smart contract audits (EVM, Move, Solana, TRON), web/API security, local tooling orchestration, and submission-ready reports.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-4.1.1-blue?style=for-the-badge" alt="version">
  <img src="https://img.shields.io/badge/bug%20bounty-hunting-red?style=for-the-badge" alt="bug bounty">
  <img src="https://img.shields.io/badge/contracts-EVM%20%7C%20Move%20%7C%20Solana%20%7C%20TRON-8A2BE2?style=for-the-badge" alt="smart contracts">
  <img src="https://img.shields.io/badge/web%2FAPI-security-orange?style=for-the-badge" alt="web/api">
  <img src="https://img.shields.io/badge/MCP-server-ready-brightgreen?style=for-the-badge" alt="MCP ready">
  <img src="https://img.shields.io/badge/reports-H1%20%7C%20Immunefi%20%7C%20Bugcrowd%20%7C%20Intigriti-informational?style=for-the-badge" alt="report platforms">
</p>

<p align="center">
  <a href="#usage">Usage</a> ·
  <a href="#agent-setup--instructions">Agent Setup</a> ·
  <a href="#mcp-server">MCP Server</a> ·
  <a href="https://bountyforge.xyz">Cloud sandbox</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

> All-round bug bounty skill for Claude Code — parallelized agents for smart contract audits (EVM, Move, Solana, TRON), web/API security, local tooling orchestration, and submission-ready reports for HackerOne, Bugcrowd, Intigriti & Immunefi.

> **AI Pentesting Tool:** Run isolated, cloud-hosted pentesting sandboxes at **[bountyforge.xyz](https://bountyforge.xyz)** — your AI key, your Firecracker microVM, your report. Pipeline: recon → hunt → triage → H1-ready report. AI slop gets you rate-limited; BountyForge gets you paid.

> **New in v3.1.0:** Al-Mizaan v3 deep validation gates, SIS-MD passive intelligence integration, agent isolation checks. See [CHANGELOG.md](CHANGELOG.md).

---

## What It Does

Bounty Forge spins up **8 specialized security agents in parallel**, each attacking a different surface of your target. Findings are deduplicated, gate-evaluated, CVSS-scored, and formatted into a submission-ready report — in minutes.

| Agent | Covers |
|---|---|
| Web / API | Auth bypass, IDOR, XSS, SSRF, SQLi, CSV injection, open redirect, path traversal, parameter pollution, GraphQL, CORS |
| Smart Contract | EVM, Move/Aptos, Solana, TRON — structural & chain-specific bugs |
| Access Control | Role bypass, init hijack, confused deputy, proxy admin |
| Business Logic | State machine abuse, workflow skip, limit bypass, payment logic |
| Crypto / Math | Overflow, precision loss, signature replay, EIP-712, nonce issues |
| Race Conditions | Front-running, sandwich, TOCTOU, rotation window races |
| Economic Security | Flash loans, oracle manipulation, inflation attacks, DeFi tokenomics |
| Recon | Subdomain takeover, secret leaks, cloud misconfig, chain explorer recon |

**Supported targets:** web/API, smart contracts, infrastructure, supply chain, internal tooling, binary analysis

**Local tooling:** When Claude Code execution is enabled, BountyForge can orchestrate local CLI tools like `nmap`, `ffuf`, `amass`, `sqlmap`, `gobuster`, `curl`, `httpx`, `wfuzz`, `zap`, `burpsuite`, and other installed scanners/fuzzers.

**Payload coverage:** Designed to explore unlimited payload variants for SQL injection, CSV injection, open redirect, XSS, SSRF, command injection, template injection, path traversal, deserialization, prototype pollution, auth bypass, business logic abuse, IDOR, CSRF, response splitting, and more.

**Reference setup files:** `references/setup.md` and `references/local-tooling.md` contain the actual Deepseek CLI, local tooling, and vulnerability environment instructions the skill uses.

**Report formats:** HackerOne · Bugcrowd · Intigriti · Immunefi · Generic

---

## AI Pentesting Tool — bountyforge.xyz

Take BountyForge hunting without spinning up your own environment. **[bountyforge.xyz](https://bountyforge.xyz)** hosts the same engine in isolated pentesting sandboxes:

- Firecracker microVM per session — your AI key, your box, your report
- Full `recon → hunt → triage → H1-ready report` pipeline in the browser
- No rate limits, no AI slop — clean, isolated execution
- Hosted skill releases managed from this repo

> **Choose your platform:** install the open-source skill here, or hunt in the cloud at [bountyforge.xyz](https://bountyforge.xyz).

---

## Installation

### Claude Code (terminal)

```bash
git clone https://github.com/Gabson0x/bountyforge.git ~/.claude/skills/bountyforge
```

Start a fresh Claude Code session — skills load at startup.

### Claude.ai (web/app)

1. Go to **Customize → Skills**
2. Make sure **Code execution** is enabled in **Settings → Capabilities**
3. Upload the `.skill` file from [Releases](https://github.com/Gabson0x/bountyforge/releases)

### Optional: Bug Bounty Intelligence MCP (smart contract scanning)

For automated Solidity scanning with Al-Mizaan v3 7-gate analysis, add the companion MCP server:

```bash
claude mcp add bug-bounty-intelligence -- npx -y bug-bounty-intelligence-mcp@latest
```

Or in `~/.claude/settings.json`:
```json
{
  "mcpServers": {
    "bug-bounty-intelligence": {
      "command": "npx",
      "args": ["-y", "bug-bounty-intelligence-mcp@latest"]
    }
  }
}
```

**Tools available:**
| Tool | Cost | Purpose |
|------|------|---------|
| `scan_contract` | $5 USDC on Base | Submit a public Solidity repo for AI security analysis |
| `get_scan_report` | Free | Poll scan status and get report URL |
| `list_vulnerability_patterns` | Free | Acceptance rates from 1,032 reconciled Sherlock findings |

BountyForge auto-detects the MCP and uses `list_vulnerability_patterns` (free) for pre-hunt bug-class prioritization. See `references/bug-bounty-intelligence-mcp.md` for full integration guide.

---

## Enabling Claude Code Execution (local execution)

To allow BountyForge to run local tools and subagents, enable Claude Code (local execution) in your Claude environment and grant the skill permission to execute shell commands.

macOS / Linux (Claude Code client):

1. Start Claude Code with code-execution enabled (follow your Claude Code client docs).
2. Ensure the shell that launches Claude Code has the tools you want on `PATH` (e.g., `nmap`, `ffuf`, `sqlmap`).
3. If using project-specific env vars, source your project file before starting Claude Code:

```bash
source .env            # or project.env
claude start           # or the command your Claude Code client uses
```

Windows (Claude.app / PowerShell):

1. Open PowerShell as the user that runs Claude.
2. Set any project env vars or tokens (example shown in `references/setup.md`).
3. Launch Claude with code execution enabled from the same session so it inherits the environment.

Notes:
- If you are using the web/app variant, go to **Settings → Capabilities** and toggle **Code execution** on. Some deployments require you to enable a "subagent" or "local tooling" checkbox; consult your Claude distribution docs.
- Always start Claude from the shell that has your project environment loaded so `deepseek export`, `nmap`, and other tools are available to the skill.
- For privacy and safety, grant execution permission only for trusted skills and projects.


## Deepseek Pro Setup (Claude CLI)

BountyForge includes `references/setup.md` so the skill can use the same Deepseek CLI environment and local tooling configuration during audit runs.

### Mac / Linux

In your project shell or project file, export:

```bash
export ANTHROPIC_BASE_URL=https://api.deepseek.com/anthropic
export ANTHROPIC_MODEL=deepseek-v4-pro
export ANTHROPIC_DEFAULT_OPUS_MODEL=deepseek-v4-pro
export ANTHROPIC_DEFAULT_SONNET_MODEL=deepseek-v4-pro
export ANTHROPIC_DEFAULT_HAIKU_MODEL=deepseek-v4-flash
export CLAUDE_CODE_SUBAGENT_MODEL=deepseek-v4-flash
export CLAUDE_CODE_EFFORT_LEVEL=max
export ANTHROPIC_AUTH_TOKEN="your-deepseek-pro-token"
```

Then bind the current repo:

```bash
deepseek export --project . --key "$ANTHROPIC_AUTH_TOKEN" --mode pro
```

Start Claude CLI from the same shell so the environment variables are active.

### Windows (PowerShell)

Use these variables in the current session:

```powershell
$env:ANTHROPIC_BASE_URL = "https://api.deepseek.com/anthropic"
$env:ANTHROPIC_MODEL = "deepseek-v4-pro"
$env:ANTHROPIC_DEFAULT_OPUS_MODEL = "deepseek-v4-pro"
$env:ANTHROPIC_DEFAULT_SONNET_MODEL = "deepseek-v4-pro"
$env:ANTHROPIC_DEFAULT_HAIKU_MODEL = "deepseek-v4-flash"
$env:CLAUDE_CODE_SUBAGENT_MODEL = "deepseek-v4-flash"
$env:CLAUDE_CODE_EFFORT_LEVEL = "max"
$env:ANTHROPIC_AUTH_TOKEN = "your-deepseek-pro-token"

deepseek export --project . --key $env:ANTHROPIC_AUTH_TOKEN --mode pro
```

For persistence, add the same variables to your PowerShell profile.

> Note: this setup is intended for temporary use inside a project or shell session so the Deepseek CLI export command can be applied without modifying the core skill files.

---

## Usage

> **⚠️ Authorization & scope — read first.** Only run BountyForge against targets you are **explicitly authorized** to test: an in-scope asset on a bug bounty program, a contract you own, or a system with written permission. Stay inside the program's scope and safe harbor, and follow its disclosure rules. BountyForge is a hunting/validation engine, not permission to audit anything you do not own or have no right to test. When in doubt, do not run it.

### How to use Bounty Forge

1. **Choose a precise scope.** For bug bounty work, point the skill at the exact contract file, API endpoint list, or web target you are testing.
2. **Enable code execution.** When Claude Code can run locally, Bounty Forge can orchestrate local tools like `nmap`, `ffuf`, `amass`, `sqlmap`, `gobuster`, `curl`, `httpx`, and `zap`.
3. **Run an audit command.** Use the examples below and include `--file-output` or `--cvss` when you want a formatted deliverable.
4. **Review findings.** The skill will classify and gate each finding, but always validate exploitability before submitting.
5. **Generate a report.** Use the built-in report mode to turn confirmed findings into platform-ready output.

### Audit a contract or repo

```
audit contracts/
```
```
run bountyforge on src/usdc.move --platform immunefi --cvss --file-output
```
>/bountyforge <targetfile>
```
check this contract for vulns --platform h1 --cvss
```

### On-chain contract address (0x…)

Point BountyForge at a deployed contract by address. It audits the verified source + ABI (or a local copy you provide) with the smart-contract agents, then gates and scores findings.

```
run bountyforge on 0x1f9840a85d5aF5bf1D1762F925BDADdC4106F984 --platform immunefi --cvss --file-output
```
```
audit this contract 0xABC…DEF — Uniswap v3 pool, in scope on Immunefi
```
```
check 0x… --chain base --platform h1 --cvss
```

> When the explorer rate-limits or source is unverified, drop a local copy in the repo and point at the file — BountyForge audits the code it can read and states plainly when it cannot.

### Web / API target

```
/bountyforge on https://api.target.com
```
```
find vulns in this API — [paste endpoints / Swagger / JS bundle]
```

### Generate a report from findings

```
write a HackerOne report for this finding: [paste notes]
```
```
generate immunefi report --cvss: [describe the vuln]
```

---

## Flags

| Flag | Description |
|---|---|
| `--platform h1` | Format output for HackerOne |
| `--platform immunefi` | Immunefi template |
| `--platform bugcrowd` | Bugcrowd format |
| `--platform intigriti` | Intigriti format |
| `--cvss` | Include full CVSS 3.1 vector string + justification |
| `--file-output` | Save report to `bountyforge-report-[timestamp].md` |
| `--full` | Run all 8 agents regardless of detected file type |

---

## How It Works

```
Discover files / scope
        ↓
Build agent bundles (source + agent instructions)
        ↓
Spawn 8 agents in parallel
        ↓
Deduplicate findings by (Target | location | bug-class)
        ↓
Gate evaluation: Refutation → Reachability → Trigger → Impact
        ↓
CVSS 3.1 scoring
        ↓
Submission-ready report
```

Every finding passes four gates before it's confirmed:

1. **Refutation** — can the attack be concretely blocked by an existing guard?
2. **Reachability** — can the vulnerable state exist in a live deployment?
3. **Trigger** — can an unprivileged actor execute it profitably?
4. **Impact** — is there material harm to an identifiable victim?

Fail any gate → rejected or demoted to a lead for manual review.

---

## Agent Setup & Instructions

BountyForge spawns **8 specialized agents in parallel** (table under [What It Does](#what-it-does)). You don't install or wire them by hand — the orchestrator builds each agent an **instruction bundle** and runs it. This section covers how those bundles are assembled and how to control a run.

### How an agent is set up

1. **Scope is fixed first.** The target — a repo path, contract file, `0x…` address, or URL/endpoint list — becomes the agent's scope. Every agent is told to stay inside it.
2. **Bundle = target + playbook.** Each agent receives the in-scope code/target plus its own attack-vector reference, checklist, and report template, drawn from `skills/` and `references/`.
3. **Parallel spawn → dedupe → gate.** All agents run concurrently; findings are deduplicated by `(target | location | bug-class)`, then run through the four gates (Refutation → Reachability → Trigger → Impact).
4. **Isolation & capability control.** Agents are sandboxed with a permission/capability model — see `tools/agent_isolation.py`, `tools/capability_registry.py`, and `references/setup.md`.

### Configure the run

| What | How |
|---|---|
| Target / scope | pass it in the prompt — `on 0x…`, `on https://…`, `audit contracts/` |
| Output platform | `--platform h1 \| immunefi \| bugcrowd \| intigriti` |
| CVSS vector | `--cvss` |
| Saved report | `--file-output` → `bountyforge-report-[timestamp].md` |
| Force all 8 agents | `--full` |
| Subagent model | `CLAUDE_CODE_SUBAGENT_MODEL` (see [Deepseek Pro Setup](#deepseek-pro-setup-claude-cli)) |
| Local tooling | used when Claude Code execution is enabled (`nmap`, `ffuf`, `sqlmap`, `httpx`, …) |

### Where the instructions live

- `SKILL.md` — the orchestrator: mode selection, trust-first workflow, gates.
- `skills/` — per-domain playbooks: `web3-audit`, `smart-contract-audit`, `web2-recon`, `web2-vuln-classes`, `bb-methodology`, `triage-validation`, `report-writing`, …
- `wiki/` — linked methodology pages: [[Methodology]], [[Proof Discipline]], [[Mature Target Hunting]], [[Trust Map]], [[A→B Chains]], [[Lead Ledger]], [[Triage]].
- `references/` — `setup.md`, `local-tooling.md`, and the attack-vector/setup references bundles inline.
- `tools/` — the Python engines behind the agents: `hunt.py`, `leads.py`, `trust_map.py`, `refutation.py`, `race_engine.py`, `ssrf_engine.py`, `kill_chain.py`, …
- `mcp/` — the [MCP server](#mcp-server) that serves the whole skill over Model Context Protocol.

---

## Tips

- **Target hot contracts.** Point BountyForge at the 2–5 files you're actively reviewing rather than an entire repo. Smaller scope = denser context per agent = higher-signal findings.
- **Run more than once.** LLM output is non-deterministic — each run can surface different vulnerabilities. Two or three passes often catch what a single pass misses.
- **Chain findings.** BountyForge automatically detects composite chains (e.g., auth bypass → privilege escalation) and reports them as a combined severity.
- **Use `--file-output`** when submitting. It saves a clean markdown report you can paste directly into the platform.

---

## Updating

```bash
cd ~/.claude/skills/bountyforge
git pull
```

BountyForge checks for updates automatically on each run and will warn you if a newer version is available.

---

## MCP Server

BountyForge ships a self-contained [Model Context Protocol](https://modelcontextprotocol.io) server under [`mcp/`](mcp/) — a **hybrid** that delivers the skill's knowledge *and* exposes its deterministic engines as callable tools, to any MCP client (Claude Desktop, Claude Code, OpenCode, …).

```bash
cd mcp
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python bountyforge_server.py
```

**Tools it exposes:**

| Tool | Layer | What it does |
|---|---|---|
| `list_skills` · `read_skill_file` · `search_skills` | knowledge | serve the skill (SKILL.md, `wiki/`, `skills/`, `references/`) as resources + search |
| `list_engines` | engines | the 31 deterministic engines in [`tools/`](tools/) with descriptions |
| `engine_help` | engines | an engine's real `--help` (safe — scans nothing) |
| `run_engine` | engines | run a whitelisted engine (`hunt`, `leads`, `trust_map`, `refutation`, `race_engine`, `ssrf_engine`, …) |

Every skill markdown file is also served as a `skill://bountyforge/…` resource, plus one prompt per skill.

> **`run_engine` is gated — the engines are the power tools.** They actively scan, so `run_engine` only runs whitelisted `tools/<name>.py` engines (no shell, no path traversal), enforces a timeout, and **requires `authorized=true`**: your attestation that you own the target or have explicit permission to test it, within scope. The knowledge tools are always safe. The 8 parallel agents and these engines are how BountyForge *works a target*; the MCP server is how a client reaches both. See [Agent Setup & Instructions](#agent-setup--instructions).

A knowledge-only variant (`skill_mcp.py`, the 3 skill tools without the engines) is included for clients that should not run scans. Client config + manifest format: [`mcp/README.md`](mcp/README.md).

---

## Structure

```
bountyforge/
├── SKILL.md                          # Main orchestrator (mode selection, workflow, gates)
├── bountyforge.skill                 # Packaged skill for web/app users
├── VERSION                           # Current version
├── README.md · CHANGELOG.md · RELEASE.md
├── wiki/                             # Linked methodology pages (Methodology, Proof Discipline, Mature Target Hunting, Trust Map, A→B Chains, Lead Ledger, Triage, …)
├── skills/                           # Per-domain playbooks (web3-audit, smart-contract-audit, web2-recon, bb-methodology, triage-validation, …)
├── tools/                            # Python engines behind the agents (hunt, leads, trust_map, refutation, race_engine, ssrf_engine, …)
├── mcp/                              # Model Context Protocol server (bountyforge_server.py hybrid: skill + engines; skill_mcp.py knowledge-only)
├── tests/                            # Test suite
└── references/
    ├── judging.md                    # 4-gate evaluation rules
    ├── supervisor.md                 # Detailed triage supervisor system
    ├── knowledge.md                  # Disclosed-report knowledge base
    ├── report-formatting.md          # Platform report templates
    ├── cvss-guide.md                 # CVSS 3.1 scoring guide
    ├── setup.md                      # Deepseek CLI environment guidance
    ├── local-tooling.md              # Local tooling and vuln coverage reference
    ├── al-mizaan-gates.md            # Al-Mizaan v3 7-gate deep validation (from Bug Bounty Intelligence MCP)
    ├── sis-intelligence.md           # SIS-MD passive security intelligence integration
    ├── isolation.md                  # Agent isolation rules and boundary enforcement
    ├── cwe-knowledge-base.md          # 1,047 CWEs across 16 agent domains with detection patterns
    ├── attack-vectors/
    │   ├── web-api-vectors.md
    │   ├── smart-contract-vectors.md
    │   ├── business-logic-vectors.md
    │   ├── external-pattern-sources.md   # audit corpora + writeups to import vuln classes from
    │   └── ...
    └── hacking-agents/
        ├── shared-rules.md
        ├── web-api-agent.md
        ├── smart-contract-agent.md
        ├── access-control-agent.md
        ├── business-logic-agent.md
        ├── crypto-math-agent.md
        ├── race-condition-agent.md
        ├── economic-security-agent.md
        └── recon-agent.md
```

---

---

## Collaboration & Integrated Projects

BountyForge v3.1.0 integrates methodologies from:

| Project | What We Integrated | Reference |
|---------|-------------------|-----------|
| [Bug Bounty Intelligence MCP](https://github.com/holistis/bug-bounty-intelligence-mcp) | Al-Mizaan v3 7-gate deep validation framework, scope-aware filtering methodology, vulnerability acceptance rates from 27,681 Sherlock/Code4rena findings | `references/al-mizaan-gates.md` |
| [3ilm MCP](https://github.com/holistis/3ilm-mcp) | Free vulnerability pattern lookup (sibling project) | Resources section |
| [SIS-MD Security Intelligence SkillMD](https://github.com/prize22/SIS-MD-Security-Intelligence-SkillMD-) | Passive security intelligence modules (metadata, secrets, fingerprinting), boundary enforcement rules, structured report format | `references/sis-intelligence.md` |

**Key lessons integrated:**
- **From Bug Bounty Intelligence:** 100% of Slither's "High" findings on a mature protocol were false positives — 89% were out-of-scope `lib/` noise. Scope-aware, context-aware analysis eliminates this class of error entirely.
- **From SIS-MD:** Passive analysis before active hunting catches metadata leaks, secret sprawl, and technology misconfigurations that active scanners miss. Masked reporting prevents the report itself from becoming a leak vector.

---

## Disclaimer

BountyForge is intended for authorized security research and bug bounty programs only. Only use it against targets you have explicit permission to test. The author is not responsible for misuse.

---

Built by [@Gabson0x](https://github.com/Gabson0x) · [Synq Studio](https://github.com/synqstudio)