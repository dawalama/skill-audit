"""Bounded inventory shared by skill and directory audits."""

import os
from pathlib import Path

from .hook_scanner import is_hook_config_file
from .package_rules import JS
from .parser import detect_format

MAX_FILES = 2000
MAX_BYTES = 32 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024

_DOC_FILES = {
    # Standard repo docs
    "readme.md",
    "changelog.md",
    "license.md",
    "licence.md",
    # Contribution / governance docs
    "contributing.md",
    "contributors.md",
    "code_of_conduct.md",
    "security.md",
    "governance.md",
    # Project management docs
    "installation.md",
    "setup.md",
    "getting-started.md",
    "architecture.md",
    "design.md",
    "roadmap.md",
    # Claude/AI config files (not skills)
    "claude.md",
    "gemini.md",
    "conventions.md",
    # Audit / pipeline docs
    "audit_report.md",
    "skill_pipeline.md",
    "store.md",
    # Project structure / meta docs
    "agents.md",
    "ethos.md",
    "todos.md",
    "browser.md",
    "vision.md",
    "philosophy.md",
}

_MCP_FILES = {"mcp.json", ".mcp.json", "claude_desktop_config.json"}

_AGENT_DOT_DIRS = {".claude", ".cursor", ".vscode", ".claude-plugin", ".agents", ".codex", ".windsurf"}

_REPO_INSTRUCTION_FILES = {"agents.md", "claude.md", "gemini.md", ".cursorrules", ".windsurfrules"}

_SCRIPT_EXTENSIONS = {
    *JS,
    ".bash",
    ".fish",
    ".ps1",
    ".py",
    ".rb",
    ".sh",
    ".zsh",
}

_SCRIPT_NAMES = {
    "bash",
    "sh",
    "zsh",
    "fish",
    "python",
    "python3",
    "node",
    "ruby",
}

_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    "build",
    "dist",
    "site-packages",
}

_AUDIT_CONTAINER_DIRS = {
    "agents",
    "commands",
    "contexts",
    "hooks",
    "roles",
    "rules",
    "skills",
}


def is_script_file(path: Path) -> bool:
    """Return True for source/script files worth trust scanning directly."""
    return path.suffix.lower() in _SCRIPT_EXTENSIONS or path.name in _SCRIPT_NAMES


def _is_audit_markdown(path: Path, base_dir: Path) -> bool:
    """Return True for markdown files that look like installable AI surfaces."""
    if path.name in {"SKILL.md", "main.md"}:
        return True
    if path.name.lower() in _DOC_FILES:
        return False

    rel_parts = [part.lower() for part in path.relative_to(base_dir).parts]
    if any(part in _AUDIT_CONTAINER_DIRS for part in rel_parts[:-1]):
        return True

    # Allow root-level files only when they declare a known skill/role format.
    if path.parent == base_dir:
        return detect_format(path) != "unknown"

    return False


def file_error(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        return "Symbolic link or non-regular file excluded"
    if path.stat().st_size > MAX_FILE_BYTES:
        return "File size limit exceeded"
    return ""


def discover(
    base: Path, docs: bool = False, instructions: bool = False, manifest: Path | None = None
) -> tuple[list[Path], int, dict[Path, str]]:
    """Walk once. Only enter dependencies underneath an explicit skill root."""
    candidates: list[Path] = []
    errors: dict[Path, str] = {}
    roots: set[Path] = set()
    companions: set[Path] = set()
    skipped = total = 0

    def walk_error(exc: OSError) -> None:
        errors[Path(exc.filename or base)] = "Directory could not be read"

    if not base.exists():
        return [], 0, {}
    for directory, dirs, files in os.walk(base, onerror=walk_error):
        root = Path(directory)
        vendored = "node_modules" in root.relative_to(base).parts
        if not vendored and {"SKILL.md", "main.md"}.intersection(files):
            roots.add(root)
        owned = root in roots or any(p in roots for p in root.parents)
        attached = owned or root in companions or any(p in companions for p in root.parents)
        # Published JS packages frequently use dist/ and build/ for entry points.
        dirs[:] = sorted(
            d
            for d in dirs
            if (d == "node_modules" and owned)
            or (vendored and d in {"dist", "build"})
            or (d not in _SKIP_DIRS and (not d.startswith(".") or d in _AGENT_DOT_DIRS))
        )
        for name in list(dirs):
            if (root / name).is_symlink():
                dirs.remove(name)
                if attached:
                    errors[root / name] = "Symbolic directory excluded"
        for filename in sorted(files):
            path = root / filename
            suffix = path.suffix.lower()
            markdown = suffix == ".md"
            instruction = filename.lower() in _REPO_INSTRUCTION_FILES or suffix == ".mdc"
            config = filename in _MCP_FILES or filename in {"hooks.json", "settings.json", "settings.local.json"}
            if vendored:
                if suffix not in JS:
                    continue
            elif not (markdown or config or (instructions and instruction) or (attached and is_script_file(path))):
                continue
            if instruction and not instructions:
                skipped += int(markdown)
                continue
            if manifest and markdown and path != manifest and not (instructions and instruction):
                continue
            if len(candidates) + len(errors) >= MAX_FILES:
                errors[path] = "Scan budget reached, remaining files excluded"
                return sorted(candidates), skipped, errors
            try:
                if problem := file_error(path):
                    errors[path] = problem
                    continue
                if config and filename not in _MCP_FILES and not is_hook_config_file(path):
                    continue
                if markdown or instruction:
                    if not (instructions and instruction) and not docs and not _is_audit_markdown(path, base):
                        skipped += 1
                        continue
                    companions.update((root / "scripts", root / path.stem))
                total += path.stat().st_size
            except (OSError, UnicodeError):
                errors[path] = "File could not be inspected"
                continue
            if total > MAX_BYTES:
                errors[path] = "Scan budget reached, remaining files excluded"
                return sorted(candidates), skipped, errors
            candidates.append(path)
    return sorted(candidates), skipped, errors
