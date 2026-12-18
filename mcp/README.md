# BountyForge MCP server

Serve BountyForge over the [Model Context Protocol](https://modelcontextprotocol.io)
so any MCP client (Claude Desktop, Claude Code, OpenCode, …) can use it as a tool
server. Two servers live here:

- **`bountyforge_server.py`** — the **hybrid** (recommended): skill knowledge **plus**
  the deterministic `../tools` engines as callable tools.
- **`skill_mcp.py`** — knowledge-only: serves the skill's markdown (resources,
  prompts, 3 tools) and nothing else. Use it for clients that must not run scans.

Both are manifest-driven and built on the `mcp` Python SDK.

---

## Hybrid server (`bountyforge_server.py`)

One server, two layers:

### Knowledge tools (from the skill)

| Tool | What it does |
|---|---|
| `list_skills` | every skill served, with descriptions |
| `read_skill_file` | read one file from a served skill (default `SKILL.md`) |
| `search_skills` | case-insensitive search across served skill files |

Plus every skill markdown file as a `skill://bountyforge/<path>` **resource**, and one
**prompt** per skill (injects `SKILL.md` + your task).

### Engine tools (from `../tools`)

| Tool | What it does |
|---|---|
| `list_engines` | the 31 deterministic engines with one-line descriptions |
| `engine_help` | an engine's real `--help` (safe — prints usage, scans nothing) |
| `run_engine` | run a whitelisted engine with CLI args |

Engines are the BountyForge scanning/analysis tools (`hunt`, `leads`, `trust_map`,
`refutation`, `race_engine`, `ssrf_engine`, `kill_chain`, `waf_detector`, …).

### ⚠️ Safety & authorization

Engines **actively scan**. `run_engine` therefore:

- runs **only** engines that exist as `../tools/<name>.py` (strict whitelist — no
  path traversal, no arbitrary command),
- never uses a shell (args are split with `shlex` and passed as a list),
- enforces a timeout (`BOUNTYFORGE_ENGINE_TIMEOUT`, default 120s),
- **requires `authorized=true`** — your attestation that you own the target or have
  explicit permission to test it, within your authorized scope. The call is refused
  without it.

The knowledge tools (`list_skills`/`read_skill_file`/`search_skills`) and
`list_engines`/`engine_help` are inert. Only `run_engine` fires anything.

> Use BountyForge only on systems you own or have explicit permission to test.
> Authorization is the operator's responsibility; the server enforces the attestation,
> not the law.

---

## Run it

```bash
cd mcp
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python bountyforge_server.py            # hybrid (skill + engines)
# or, knowledge only:
python skill_mcp.py bountyforge.json
```

The server speaks MCP over stdio.

## Client config

```json
{
  "mcpServers": {
    "bountyforge": {
      "command": "python",
      "args": ["/absolute/path/to/bountyforge/mcp/bountyforge_server.py"]
    }
  }
}
```

For the knowledge-only server, point `args` at `skill_mcp.py` and `bountyforge.json`.

## Manifest format (`bountyforge.json`)

```json
{
  "server_name": "bountyforge",
  "instructions": "…operating rules injected into the client…",
  "skills": [
    { "slug": "bountyforge", "path": "..", "entry": "SKILL.md", "description": "…" }
  ]
}
```

- `path` — skill directory; relative paths resolve against this `mcp/` folder
  (`..` = the repo root, so SKILL.md + `wiki/` + `skills/` + `references/` are served).
- `entry` — the skill's main file (default `SKILL.md`); its YAML frontmatter
  `name`/`description` become the skill metadata.

> `MAX_FILES_PER_SKILL` in `skill_mcp.py` is raised to 1000 (upstream default 300)
> because BountyForge's tree exceeds 300 text files and would otherwise truncate `wiki/`.