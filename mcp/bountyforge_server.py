#!/usr/bin/env python3
"""BountyForge MCP server — hybrid: skill knowledge + deterministic engines.

Two layers over one MCP server:

1. **Skill knowledge** (reuses `skill_mcp.py`): the BountyForge skill — SKILL.md,
   wiki/, skills/, references/ — is served as MCP resources, prompts, and the
   `list_skills` / `read_skill_file` / `search_skills` tools.

2. **Engines** (this file): the deterministic tools in `../tools` (hunt, leads,
   trust_map, refutation, race_engine, ssrf_engine, kill_chain, waf_detector, …)
   are exposed as callable MCP tools:
     - `list_engines`  — every engine + its one-line description.
     - `engine_help`   — an engine's own `--help` (safe: prints usage, scans nothing).
     - `run_engine`    — run a whitelisted engine with CLI args.

 SAFETY / AUTHORIZATION
   Engines may perform ACTIVE scanning (HTTP requests, port/SSRF/race probes).
   `run_engine` therefore:
     - only runs engines that exist as `../tools/<name>.py` (strict whitelist —
       no path traversal, no arbitrary command),
     - never uses a shell (args are passed as a list via shlex),
     - enforces a timeout,
     - REQUIRES `authorized=True`, the operator's attestation that they own the
       target or have explicit permission to test it.
   Use only on systems you own or have explicit permission to test. Authorization
   is the operator's responsibility; the server enforces the attestation, not the law.

Usage:
    python bountyforge_server.py [manifest.json]
"""

from __future__ import annotations

import ast
import os
import shlex
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent                 # repo root (mcp/ is one level down)
TOOLS_DIR = ROOT / "tools"
DEFAULT_MANIFEST = HERE / "bountyforge.json"
TIMEOUT = int(os.environ.get("BOUNTYFORGE_ENGINE_TIMEOUT", "120"))
MAX_OUTPUT = 60_000

sys.path.insert(0, str(HERE))
import skill_mcp  # noqa: E402  (the reusable skill-serving layer)


# --------------------------------------------------------------------------- #
# Engine helpers (module-level so they are unit-testable without a server)
# --------------------------------------------------------------------------- #

def engine_names() -> list[str]:
    """Whitelisted engine names = basenames of ../tools/*.py."""
    if not TOOLS_DIR.is_dir():
        return []
    return sorted(p.stem for p in TOOLS_DIR.glob("*.py"))


def _engine_path(engine: str) -> Path | None:
    """Resolve an engine name to ../tools/<engine>.py, or None if not whitelisted."""
    if engine not in engine_names():
        return None
    return TOOLS_DIR / f"{engine}.py"


def engine_description(engine: str) -> str:
    """First line of an engine's module docstring (parsed, never executed)."""
    path = TOOLS_DIR / f"{engine}.py"
    try:
        tree = ast.parse(path.read_text(errors="replace"))
        doc = ast.get_docstring(tree)
        if doc:
            line = doc.strip().splitlines()[0].strip()
            return line
    except (OSError, SyntaxError):
        pass
    return ""


def _clip(text: str) -> str:
    text = text or ""
    return text if len(text) <= MAX_OUTPUT else text[:MAX_OUTPUT] + "\n… [truncated]"


def _run(cmd: list[str], timeout: int) -> str:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, cwd=str(ROOT),
        )
    except subprocess.TimeoutExpired:
        return f"[engine timed out after {timeout}s]"
    except OSError as exc:
        return f"[failed to run engine: {exc}]"
    out = (proc.stdout or "") + (("\n--- stderr ---\n" + proc.stderr) if proc.stderr else "")
    return f"[exit {proc.returncode}]\n{_clip(out)}"


# --------------------------------------------------------------------------- #
# MCP tool implementations
# --------------------------------------------------------------------------- #

def list_engines() -> str:
    """List every BountyForge deterministic engine (../tools) with its description.

    These are the engines the skill's agents drive. Use `engine_help <name>` for a
    engine's full CLI options, and `run_engine` to execute one (authorization required).
    """
    names = engine_names()
    if not names:
        return f"no engines found (expected .py files in {TOOLS_DIR})"
    return "\n".join(f"- {n}: {engine_description(n)}" for n in names)


def engine_help(engine: str) -> str:
    """Show one engine's `--help` (its real CLI options). Safe: prints usage only, runs no scan.

    Args:
        engine: engine name as returned by `list_engines` (e.g. "hunt", "leads").
    """
    path = _engine_path(engine)
    if path is None:
        return f"unknown engine '{engine}'; available: {', '.join(engine_names())}"
    return _run([sys.executable, str(path), "--help"], timeout=30)


def run_engine(engine: str, args: str = "", authorized: bool = False) -> str:
    """Run a whitelisted BountyForge engine and return its output.

    ENGINES MAY ACTUALLY SCAN. You must set `authorized=true` ONLY when you own the
    target or have explicit written permission to test it, and the target is inside
    your authorized scope. The call is refused otherwise.

    Args:
        engine: engine name from `list_engines` (e.g. "hunt", "ssrf_engine").
        args: CLI arguments as a single string, e.g. "--target https://x --cookie s=1".
        authorized: must be true; attests you are permitted to test the target.
    """
    if not authorized:
        return (
            "REFUSED: run_engine requires authorized=true. Engines perform active "
            "scanning — set authorized=true only for a target you own or have explicit "
            "permission to test, within your authorized scope."
        )
    path = _engine_path(engine)
    if path is None:
        return f"unknown engine '{engine}'; available: {', '.join(engine_names())}"
    try:
        argv = shlex.split(args) if args else []
    except ValueError as exc:
        return f"bad args: {exc}"
    cmd = [sys.executable, str(path), *argv]
    return _run(cmd, timeout=TIMEOUT)


# --------------------------------------------------------------------------- #
# Server assembly
# --------------------------------------------------------------------------- #

def build(manifest_path: Path = DEFAULT_MANIFEST):
    """Build the hybrid server: skill knowledge (skill_mcp) + engine tools."""
    manifest, index = skill_mcp.load_manifest(manifest_path)
    server = skill_mcp.build_server(manifest, index)   # registers skill resources/prompts/tools

    # register the engine tools on the same server
    server.tool()(list_engines)
    server.tool()(engine_help)
    server.tool()(run_engine)
    return server


def main() -> None:
    manifest_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_MANIFEST
    build(manifest_path).run()


if __name__ == "__main__":
    main()