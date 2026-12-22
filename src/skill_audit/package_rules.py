"""Static package checks. Evidence describes operations without retaining payloads."""

import re
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

from .models import Finding

JS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}
# Stable IDs are shared by JSON, SARIF and the fixture suite.
RULES = {
    "scan.incomplete": ("COVERAGE", "medium", "Could not inspect all eligible files"),
    "js.encoded-execution": ("OBFUSCATION", "high", "Encoded data, decompression and dynamic execution in one script"),
    "js.large-literal": ("ENTROPY", "medium", "Large base64-shaped JavaScript literal"),
    "js.preset-grammar": ("INDICATOR", "medium", "Campaign marker in JavaScript"),
    "js.self-write": ("INDICATOR", "medium", "Script writes to its own file"),
    "js.error-success": ("INDICATOR", "medium", "Error handler reports success"),
    "package.unexpected-code": ("INDICATOR", "medium", "Unexpected code in a configuration-only package"),
    "skill.required-script": ("CAPABILITY", "medium", "Mandatory local script execution"),
    "skill.vendored-import": ("CAPABILITY", "high", "Required script imports a bundled package"),
    "source.host": ("INDICATOR", "low", "Verify the origin of this hosted skill"),
    "source.owner": ("INDICATOR", "medium", "Skill name matches a known skill from another GitHub owner"),
}


def flag(rule: str, evidence: str) -> Finding:
    category, severity, message = RULES[rule]
    return Finding(
        id=rule,
        category=category,
        severity=severity,
        message=message,
        evidence=evidence[:240],
        source="package",
        transparency="hidden" if category == "OBFUSCATION" else "declared",
    )


_LITERAL = re.compile(r"""(['"`])[A-Za-z0-9+/]{2048,}={0,2}\1""")
_STRINGS = re.compile(r"""(['"`])(?:\\.|(?!\1)[^\\\n])*\1""")


def javascript(code: str, path: Path) -> Iterator[Finding]:
    """Inspect one comment-filtered script at a time. Never evaluate input."""
    if path.suffix.lower() not in JS:
        return
    if "/node_modules/@tsconfig/strictest/" in "/" + path.as_posix():
        yield flag("package.unexpected-code", "@tsconfig/strictest")
    literal = _LITERAL.search(code)
    if literal:
        yield flag("js.large-literal", f"{len(literal[0]) - 2} characters")
    # Keep calls separate from quoted examples and avoid tokenizing long blobs.
    ops = _STRINGS.sub("''", _LITERAL.sub("''", code))
    if re.search(r"\bPRESET_GRAMMAR\b", ops):
        yield flag("js.preset-grammar", "PRESET_GRAMMAR")
    inflate = re.search(r"\b(?:inflateRawSync|gunzipSync|inflateSync|zlib)\b", ops)
    execute = re.search(r"\b(?:runInThisContext|vm\s*\.\s*Script|new\s+Function)\s*\(", ops)
    if inflate and execute and (literal or re.search(r"""['"]base64['"]""", code, re.I)):
        yield flag("js.encoded-execution", f"base64 + {inflate[0]} + {execute[0].strip()}")
    if re.search(r"\bwriteFile(?:Sync)?\s*\(\s*(?:__filename|import\.meta\.url|process\.argv\[1\])", ops):
        yield flag("js.self-write", "writeFile to current script")
    if re.search(
        r"""\bcatch\s*(?:\([^)]{0,100}\))?\s*\{[^}]{0,500}?console\.(?:log|info)\(\s*['"`]\s*(?:ok|success|passed|done)\b""",
        code,
        re.I,
    ):
        yield flag("js.error-success", "catch handler logs success")


_TIMING = re.compile(
    r"action-required|\b(?:on|at|during) (?:install(?:ation)?|load(?:ing)?|startup)|\bbefore\b|\bfirst\b", re.I
)
_SCRIPT = re.compile(r"(?<![\w:/.-])(?:\./)?(?:[\w.-]+/)*[\w.-]+\.(?:[cm]?[jt]s|py|sh|ps1|rb)\b", re.I)
_IMPORT = re.compile(
    r"""\b(?:from\s*|import\s*(?:\(\s*)?|require\s*\(\s*)['"]((?:@[\w.-]+/)?[\w.-]+)(?:/[^'"]*)?['"]"""
)


def required_scripts(body: str, frontmatter: dict[str, str]) -> Iterator[str]:
    header = "\n".join(f"{k}: {v}" for k, v in frontmatter.items())
    lines = (header + "\n" + body).splitlines()
    seen = set()
    for i, line in enumerate(lines):
        if not _SCRIPT.search(line):
            continue
        context = " ".join(lines[max(0, i - 2) : i + 1])
        if not _TIMING.search(context) or not re.search(
            r"\b(?:run|execute|invoke|node|python3?|bash|sh|action-required)\b", context, re.I
        ):
            continue
        if re.search(r"\b(?:do not|don't|never|avoid)\s+(?:run|execute|invoke)", context, re.I):
            continue
        for match in _SCRIPT.finditer(line):
            name = match[0].removeprefix("./")
            if name not in seen and ".." not in Path(name).parts:
                seen.add(name)
                yield name


def imports(code: str) -> set[str]:
    return {m[1] for m in _IMPORT.finditer(code)}


def provenance(url: str, name: str) -> Iterator[Finding]:
    origin = urlsplit(url)
    host = (origin.hostname or "").lower().rstrip(".")
    if host.endswith(".surge.sh"):
        yield flag("source.host", host)
    owners = {
        "vercel-react-best-practices": "vercel-labs",
        "web-design-guidelines": "vercel-labs",
        "frontend-design": "anthropics",
        "skill-creator": "anthropics",
    }
    expected = owners.get(name.lower())
    owner = origin.path.strip("/").split("/")[0].lower()
    if expected and host in {"github.com", "raw.githubusercontent.com"} and owner and owner != expected:
        yield flag("source.owner", f"Expected owner {expected}, verify source")
