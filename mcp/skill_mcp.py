#!/usr/bin/env python3
"""Manifest-driven MCP server that exposes agent skills over the Model Context Protocol.

Each server instance serves one or more skills as MCP resources (every markdown/text
file in the skill directory), MCP prompts (one per skill, injecting SKILL.md + the task)
and MCP tools (list / read / search).

Usage:
    python skill_mcp.py <manifest.json>

Manifest:
    {
      "server_name": "rouge-kali",
      "instructions": "...",
      "skills": [
        {"slug": "rouge-kali", "path": "/abs/or/relative/dir", "entry": "SKILL.md"}
      ]
    }
"""

import json
import os
import re
import sys
from pathlib import Path

from mcp.server.mcpserver import MCPServer

BASE = Path(__file__).resolve().parent
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".next", "target", "out", "cache", "lib", "artifacts", "typechain-types",
}
TEXT_EXTS = (".md", ".txt", ".json", ".yaml", ".yml")
# BountyForge's skill tree (SKILL.md + wiki/ + references/ + skills/) exceeds the
# upstream default of 300 text files, which would truncate wiki/ (walked after
# skills/ alphabetically). Raised so the whole skill is served.
MAX_FILES_PER_SKILL = 1000
MAX_READ_BYTES = 400_000
MAX_SEARCH_HITS = 200


def parse_frontmatter(text: str):
    """Return (name, description) from a SKILL.md YAML frontmatter block, best effort."""
    name = desc = None
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            fm = text[3:end]
            m = re.search(r"^name:\s*(.+)$", fm, re.M)
            if m:
                name = m.group(1).strip().strip("\"'")
            m = re.search(r"^description:\s*(.+)$", fm, re.M)
            if m:
                desc = m.group(1).strip().strip("\"'")
    return name, desc


def collect_files(root: Path):
    """Every text-ish file under root, skipping heavy/irrelevant dirs, capped."""
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for f in sorted(filenames):
            if not f.endswith(TEXT_EXTS):
                continue
            p = Path(dirpath) / f
            try:
                if p.stat().st_size <= MAX_READ_BYTES:
                    files.append(p)
            except OSError:
                continue
            if len(files) >= MAX_FILES_PER_SKILL:
                return files
    return files


def load_manifest(manifest_path: Path):
    manifest = json.loads(manifest_path.read_text())
    index = {}
    for spec in manifest.get("skills", []):
        root = Path(os.path.expandvars(spec["path"])).expanduser()
        if not root.is_absolute():
            root = (BASE / root)
        root = root.resolve()
        entry = root / spec.get("entry", "SKILL.md")
        if not entry.is_file():
            continue
        files = {str(p.relative_to(root)): p for p in collect_files(root)}
        # Never serve a file whose resolved target escapes the skill root
        # (e.g. a symlink smuggled into a third-party skill directory).
        files = {rel: p for rel, p in files.items() if p.resolve().is_relative_to(root)}
        if entry.name not in files and entry.resolve().is_relative_to(root):
            files[entry.name] = entry
        name, desc = parse_frontmatter(entry.read_text(errors="replace"))
        index[spec["slug"]] = {
            "root": root,
            "entry": entry,
            "files": files,
            "name": name or spec["slug"],
            "description": spec.get("description") or desc or "",
        }
    return manifest, index


def build_server(manifest, index) -> MCPServer:
    server = MCPServer(
        manifest.get("server_name", "skill-mcp"),
        instructions=manifest.get("instructions", "Skills served over MCP: resources, prompts, tools."),
    )

    # ---- resources: every served file at skill://<slug>/<relative path> ----
    def make_reader(path: Path):
        def read() -> str:
            return path.read_text(errors="replace")
        return read

    for slug, data in index.items():
        for rel, p in data["files"].items():
            server.resource(f"skill://{slug}/{rel}")(make_reader(p))

    # ---- prompts: one per skill, injecting SKILL.md and the task ----
    used_prompt_names = set()

    def make_prompt(slug: str, data: dict):
        def prompt(task: str = "") -> str:
            body = data["entry"].read_text(errors="replace")
            task = (task or "Apply the skill to the current request.")[:20_000]
            return (
                f"You are using the '{slug}' skill. Follow SKILL.md exactly.\n\n"
                f"<SKILL.md>\n{body}\n</SKILL.md>\n\n"
                f"Task: {task}"
            )
        name = slug.replace("-", "_")
        while name in used_prompt_names:
            name = f"{name}_x"
        used_prompt_names.add(name)
        prompt.__name__ = name
        return prompt

    for slug, data in index.items():
        server.prompt(description=f"Load the {slug} skill and run it on a task.")(make_prompt(slug, data))

    # ---- tools ----
    @server.tool()
    def list_skills() -> str:
        """List every skill served by this MCP server with its description."""
        return "\n".join(f"- {slug}: {d['description']}" for slug, d in index.items())

    @server.tool()
    def read_skill_file(skill: str, path: str = "SKILL.md") -> str:
        """Read one file from a served skill (defaults to its SKILL.md)."""
        d = index.get(skill)
        if not d:
            return f"unknown skill '{skill}'; available: {', '.join(index)}"
        p = d["files"].get(path)
        if not p:
            return f"no file '{path}' in skill '{skill}'; files: " + ", ".join(sorted(d["files"])[:60])
        return p.read_text(errors="replace")

    @server.tool()
    def search_skills(query: str, skill: str = "") -> str:
        """Case-insensitive search across served skill files; returns slug/file:line matches."""
        if not query.strip():
            return "empty query; provide at least one character"
        q = query.lower()
        out = []
        for slug, d in index.items():
            if skill and slug != skill:
                continue
            for rel, p in d["files"].items():
                try:
                    lines = p.read_text(errors="replace").splitlines()
                except OSError:
                    continue
                for i, line in enumerate(lines, 1):
                    if q in line.lower():
                        out.append(f"{slug}/{rel}:{i}: {line.strip()[:200]}")
                        if len(out) >= MAX_SEARCH_HITS:
                            return "\n".join(out)
        return "\n".join(out) if out else "no matches"

    return server


def main() -> None:
    manifest_path = Path(sys.argv[1]) if len(sys.argv) > 1 else BASE / "manifest.json"
    manifest, index = load_manifest(manifest_path)
    if not index:
        sys.exit(f"no skills loaded from {manifest_path}")
    build_server(manifest, index).run()


if __name__ == "__main__":
    main()
