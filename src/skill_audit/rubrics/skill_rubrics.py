"""Skill scoring rubrics.

5 dimensions: completeness, clarity, actionability, safety, testability.
"""

import re
from pathlib import Path

from .. import package_rules
from ..code_projection import executable_text, project_code
from ..config import WeightsConfig
from ..models import Finding, ScoreDimension
from ..parser import ParsedArtifact

# Action verbs that indicate actionable steps
ACTION_VERBS = {
    "run", "check", "verify", "read", "write", "create", "delete", "update",
    "find", "search", "grep", "parse", "detect", "analyze", "generate",
    "build", "test", "deploy", "install", "configure", "set", "add",
    "remove", "fix", "debug", "inspect", "validate", "confirm", "report",
    "output", "compile", "execute", "fetch", "load", "save", "open",
    "close", "start", "stop", "restart", "push", "pull", "merge",
    "clone", "copy", "move", "rename", "list", "show", "print", "log",
    "use", "apply", "resolve", "ensure", "identify", "scan", "review",
}


def _is_runbook(a: ParsedArtifact) -> bool:
    """Detect if this is a runbook-style skill (rich body, no structured sections).

    Also treats claude-native and unknown format skills as runbooks if they have
    a rich body — these formats don't use dotai-style ## Steps/Inputs/Examples
    sections, so they should be scored on body richness instead.
    """
    has_structured = bool(a.steps or a.inputs or a.examples)
    has_rich_body = len(a.raw_body) > 200
    # Explicit runbook: rich body with no structured sections
    if has_rich_body and not has_structured:
        return True
    # Non-dotai formats with rich body: treat as runbook even if they happen to
    # have some parsed sections (e.g., a ## Steps header that was auto-detected)
    if a.format in ("claude-native", "unknown") and has_rich_body:
        return True
    return False


def _body_richness(body: str) -> dict:
    """Analyze richness of a raw body: sections, bullets, code blocks, length."""
    sections = len(re.findall(r"^##+ .+", body, re.MULTILINE))
    bullets = len(re.findall(r"^[-*] .+", body, re.MULTILINE))
    code_blocks = len(re.findall(r"```", body)) // 2
    numbered = len(re.findall(r"^\d+\. .+", body, re.MULTILINE))
    words = len(body.split())
    return {
        "sections": sections,
        "bullets": bullets,
        "code_blocks": code_blocks,
        "numbered": numbered,
        "words": words,
    }


def score_skill(
    artifact: ParsedArtifact,
    ignore_categories: set[str] | None = None,
    custom_patterns: list[tuple[str, str, str]] | None = None,
    weights: WeightsConfig | None = None,
    trust_inline: bool = True,
) -> list[ScoreDimension]:
    """Score a skill across 6 dimensions. Returns list of ScoreDimension.

    custom_patterns: optional list of (regex, description, category) to add
    to the trust scan. Loaded from config file custom patterns section.
    weights: optional WeightsConfig to override default dimension weights.
    trust_inline: when False, ignore-next-line directives are not honored.
    """
    w = weights or WeightsConfig()
    return [
        _score_completeness(artifact, weight=w.completeness),
        _score_clarity(artifact, weight=w.clarity),
        _score_actionability(artifact, weight=w.actionability),
        _score_safety(artifact, weight=w.safety),
        _score_testability(artifact, weight=w.testability),
        _score_trust(artifact, ignore_categories=ignore_categories, custom_patterns=custom_patterns, weight=w.trust, entropy_threshold=w.entropy_threshold, trust_inline=trust_inline),
    ]


def _score_completeness(a: ParsedArtifact, weight: float = 0.20) -> ScoreDimension:
    """Has description, steps/body, examples, gotchas, inputs."""
    score = 0.0
    details: list[str] = []
    suggestions: list[str] = []
    runbook = _is_runbook(a)
    richness = _body_richness(a.raw_body) if runbook else {}

    # Description (0.25)
    if a.description:
        score += 0.25
        details.append("Has description")
    else:
        suggestions.append("Add a description explaining what this skill does")

    # Steps or body (0.25)
    if a.steps:
        score += 0.25
        details.append(f"Has {len(a.steps)} steps")
    elif runbook:
        # Rich runbook body is a valid alternative to structured steps
        if richness["sections"] >= 2 or richness["bullets"] >= 3:
            score += 0.25
            details.append(f"Rich runbook body ({richness['words']} words, {richness['sections']} sections, {richness['bullets']} bullets)")
        else:
            score += 0.18
            details.append(f"Has runbook body ({richness['words']} words)")
            suggestions.append("Add more structure (sections or bullet lists) to the body")
    elif a.raw_body and len(a.raw_body) > 50:
        score += 0.15
        details.append("Has body content (but no structured steps)")
        suggestions.append("Break instructions into numbered steps for clarity")
    else:
        suggestions.append("Add steps (numbered list) describing the workflow")

    # Examples (0.20)
    if a.examples:
        score += 0.20
        details.append(f"Has {len(a.examples)} examples")
    elif runbook and richness.get("code_blocks", 0) >= 1:
        score += 0.12
        details.append(f"Has {richness['code_blocks']} code block(s) in body (inline examples)")
        suggestions.append("Add a dedicated ## Examples section for discoverability")
    else:
        suggestions.append("Add usage examples showing how to invoke this skill")

    # Gotchas (0.15)
    if a.gotchas:
        score += 0.15
        details.append(f"Has {len(a.gotchas)} gotchas")
    elif runbook and _body_has_warnings(a.raw_body):
        score += 0.10
        details.append("Body contains warning/caveat language")
        suggestions.append("Extract warnings into a dedicated ## Gotchas section")
    else:
        suggestions.append("Add gotchas/caveats to warn about common failure points")

    # Inputs (0.15)
    if a.inputs:
        score += 0.15
        details.append(f"Has {len(a.inputs)} inputs defined")
    elif runbook:
        # Runbook skills often don't have formal inputs — don't penalize as hard
        score += 0.08
        details.append("Runbook style (no formal inputs)")
    else:
        suggestions.append("Define input parameters if the skill accepts any")

    return ScoreDimension(
        name="completeness",
        score=min(score, 1.0),
        weight=weight,
        details=details,
        suggestions=suggestions,
    )


def _score_clarity(a: ParsedArtifact, weight: float = 0.15) -> ScoreDimension:
    """Description length, step count or body structure, concrete language."""
    score = 0.0
    details: list[str] = []
    suggestions: list[str] = []
    runbook = _is_runbook(a)
    richness = _body_richness(a.raw_body) if runbook else {}

    # Description length (0.35)
    desc_len = len(a.description)
    if 20 <= desc_len <= 200:
        score += 0.35
        details.append(f"Description length ({desc_len} chars) is ideal")
    elif desc_len > 0:
        score += 0.15
        if desc_len < 20:
            suggestions.append("Description is too short — expand to 20-200 characters")
        else:
            suggestions.append("Description is very long — consider trimming to under 200 characters")
    else:
        suggestions.append("Add a clear, concise description (20-200 characters ideal)")

    # Structure (0.35) — steps for structured skills, body richness for runbooks
    step_count = len(a.steps)
    if 3 <= step_count <= 10:
        score += 0.35
        details.append(f"Step count ({step_count}) is ideal")
    elif step_count > 0:
        score += 0.15
        if step_count < 3:
            suggestions.append("Consider adding more steps (3-10 is ideal)")
        else:
            suggestions.append(f"Too many steps ({step_count}) — consider grouping or splitting the skill")
    elif runbook:
        # Score based on body structure instead
        if richness["sections"] >= 3 and richness["bullets"] >= 5:
            score += 0.35
            details.append(f"Well-structured body ({richness['sections']} sections, {richness['bullets']} bullets)")
        elif richness["sections"] >= 2 or richness["bullets"] >= 3:
            score += 0.25
            details.append(f"Structured body ({richness['sections']} sections, {richness['bullets']} bullets)")
        else:
            score += 0.12
            details.append(f"Has body content ({richness['words']} words)")
            suggestions.append("Add section headers (##) and bullet lists to improve scannability")
    elif a.raw_body:
        score += 0.10
        details.append("Has body content but no structured steps")
    else:
        suggestions.append("Add numbered steps (3-10 ideal)")

    # Concrete language (0.30) — check for vague words
    vague_words = {"somehow", "maybe", "possibly", "etc", "stuff", "things", "whatever"}
    text = f"{a.description} {' '.join(a.steps)} {a.raw_body}".lower()
    vague_found = [w for w in vague_words if w in text.split()]
    if not vague_found:
        score += 0.30
        details.append("Language is concrete and specific")
    else:
        score += 0.10
        suggestions.append(f"Replace vague words: {', '.join(vague_found)}")

    return ScoreDimension(
        name="clarity",
        score=min(score, 1.0),
        weight=weight,
        details=details,
        suggestions=suggestions,
    )


def _score_actionability(a: ParsedArtifact, weight: float = 0.20) -> ScoreDimension:
    """Steps start with action verbs, reference tools/commands, inputs have descriptions."""
    score = 0.0
    details: list[str] = []
    suggestions: list[str] = []
    runbook = _is_runbook(a)
    richness = _body_richness(a.raw_body) if runbook else {}

    # Steps start with action verbs (0.40)
    if a.steps:
        action_steps = 0
        for step in a.steps:
            first_word = step.split()[0].lower().rstrip(",:") if step.split() else ""
            if first_word in ACTION_VERBS:
                action_steps += 1
        ratio = action_steps / len(a.steps)
        score += 0.40 * ratio
        if ratio >= 0.8:
            details.append("Steps start with action verbs")
        else:
            suggestions.append("Start each step with an action verb (Run, Check, Verify, etc.)")
    elif runbook:
        # Check if body bullets/numbered items use action language
        action_lines = len(re.findall(
            r"^[-*] (" + "|".join(ACTION_VERBS) + r")\b",
            a.raw_body.lower(),
            re.MULTILINE,
        ))
        numbered_items = richness.get("numbered", 0)
        if action_lines >= 3 or numbered_items >= 3:
            score += 0.35
            details.append(f"Body contains actionable instructions ({action_lines} action items, {numbered_items} numbered)")
        elif action_lines >= 1 or numbered_items >= 1:
            score += 0.20
            details.append("Body has some actionable content")
            suggestions.append("Add more action-oriented bullet points or numbered steps")
        else:
            score += 0.10
            details.append("Runbook body present")
            suggestions.append("Add action-oriented instructions (bullet points starting with verbs)")
    else:
        suggestions.append("Add steps that start with action verbs")

    # Steps reference tools or commands (0.30)
    if a.steps:
        has_tool_ref = any(
            re.search(r"`[^`]+`|Read|Grep|Glob|Bash|git |npm |python |pytest", step)
            for step in a.steps
        )
        if has_tool_ref:
            score += 0.30
            details.append("Steps reference specific tools or commands")
        else:
            score += 0.10
            suggestions.append("Reference specific tools or commands in steps (e.g. `git diff`, Grep)")
    elif runbook:
        # Check body for tool/command references
        has_refs = bool(re.search(r"`[^`]+`|```", a.raw_body))
        if has_refs:
            score += 0.25
            details.append("Body references tools or includes code")
        else:
            score += 0.10
            suggestions.append("Include code examples or tool references in the body")

    # Inputs have descriptions (0.30)
    if a.inputs:
        described = sum(1 for i in a.inputs if i.get("description"))
        ratio = described / len(a.inputs)
        score += 0.30 * ratio
        if ratio >= 1.0:
            details.append("All inputs have descriptions")
        else:
            suggestions.append("Add descriptions to all input parameters")
    else:
        # No inputs isn't necessarily bad — give partial credit
        score += 0.15
        details.append("No inputs defined (not always needed)")

    return ScoreDimension(
        name="actionability",
        score=min(score, 1.0),
        weight=weight,
        details=details,
        suggestions=suggestions,
    )


def _body_has_warnings(body: str) -> bool:
    """Check if body contains warning/caveat language."""
    warning_patterns = [
        r"\bdon'?t\b", r"\bnever\b", r"\bavoid\b", r"\bcareful\b",
        r"\bwarn", r"\bcaveat\b", r"\brisk\b", r"\bdanger",
        r"\bnot to\b", r"\bwithout\b.*\bwill\b", r"\bmust not\b",
    ]
    body_lower = body.lower()
    return any(re.search(p, body_lower) for p in warning_patterns)


def _score_safety(a: ParsedArtifact, weight: float = 0.15) -> ScoreDimension:
    """Has gotchas, gotchas are specific, mentions error handling."""
    score = 0.0
    details: list[str] = []
    suggestions: list[str] = []

    # Has gotchas (0.40)
    if a.gotchas:
        score += 0.40
        details.append(f"Has {len(a.gotchas)} gotchas")
    else:
        suggestions.append("Add gotchas/caveats to warn about common failure points")

    # Gotchas are specific (>30 chars each) (0.30)
    if a.gotchas:
        specific = sum(1 for g in a.gotchas if len(g) > 30)
        ratio = specific / len(a.gotchas)
        score += 0.30 * ratio
        if ratio >= 0.8:
            details.append("Gotchas are specific and detailed")
        else:
            suggestions.append("Make gotchas more specific (>30 chars each with concrete details)")
    else:
        suggestions.append("Add specific gotchas (describe what can go wrong and why)")

    # Mentions error handling (0.30) — anywhere in the content
    all_text = f"{a.description} {' '.join(a.steps)} {' '.join(a.gotchas)} {a.raw_body}".lower()
    error_keywords = {"error", "fail", "exception", "retry", "rollback", "timeout", "invalid", "check"}
    found = error_keywords & set(all_text.split())
    if found:
        score += 0.30
        details.append("Mentions error handling concepts")
    else:
        score += 0.05
        suggestions.append("Address what happens when things go wrong (errors, failures, retries)")

    return ScoreDimension(
        name="safety",
        score=min(score, 1.0),
        weight=weight,
        details=details,
        suggestions=suggestions,
    )


def _score_testability(a: ParsedArtifact, weight: float = 0.10) -> ScoreDimension:
    """Has examples, examples include parameters, show expected behavior."""
    score = 0.0
    details: list[str] = []
    suggestions: list[str] = []
    runbook = _is_runbook(a)
    richness = _body_richness(a.raw_body) if runbook else {}

    # Has examples (0.40)
    if a.examples:
        score += 0.40
        details.append(f"Has {len(a.examples)} examples")
    elif runbook:
        # Check for inline examples in body (code blocks, "Example:" patterns)
        example_markers = len(re.findall(r"(?i)\bexample\b|```|e\.g\.", a.raw_body))
        if example_markers >= 2:
            score += 0.30
            details.append("Body contains inline examples")
        elif example_markers >= 1:
            score += 0.15
            details.append("Body has some example content")
            suggestions.append("Add more concrete examples to the body")
        else:
            suggestions.append("Add examples showing how to use this skill")
    else:
        suggestions.append("Add examples showing how to use this skill")

    # Examples include parameters (0.30)
    if a.examples:
        has_params = sum(1 for ex in a.examples if "=" in ex or "--" in ex or re.search(r"`[^`]+`", ex))
        if has_params:
            ratio = has_params / len(a.examples)
            score += 0.30 * ratio
            details.append("Examples include parameters/flags")
        else:
            score += 0.05
            suggestions.append("Include parameter values in examples (e.g. scope=src/)")
    elif runbook and richness.get("code_blocks", 0) >= 1:
        score += 0.15
        details.append("Body code blocks serve as examples")
    else:
        suggestions.append("Add examples with concrete parameter values")

    # Examples show expected behavior (0.30) — look for output/result descriptions
    if a.examples:
        has_description = sum(
            1 for ex in a.examples
            if len(ex) > 30 or ":" in ex
        )
        if has_description:
            ratio = has_description / len(a.examples)
            score += 0.30 * ratio
            details.append("Examples describe expected behavior")
        else:
            suggestions.append("Add descriptions to examples showing expected behavior")
    elif runbook and richness.get("sections", 0) >= 2:
        # Rich runbook content implicitly describes expected behavior
        score += 0.15
        details.append("Structured body describes expected behavior")
    else:
        suggestions.append("Add examples that describe expected outcomes")

    return ScoreDimension(
        name="testability",
        score=min(score, 1.0),
        weight=weight,
        details=details,
        suggestions=suggestions,
    )


# =============================================================================
# Trust scan pattern categories
# Inspired by real attack campaigns (ClawHavoc, typosquatting, etc.)
# and tools like Snyk agent-scan.
# =============================================================================

# --- Destructive operations ---
# NOTE: These are checked with context awareness — patterns found only in
# description/gotchas prose (documenting dangers, not executing them) are
# excluded via _is_documentation_context().
_DESTRUCTIVE_PATTERNS = [
    # rm -rf of root, home, or a glob of them — the catastrophic cases. A scoped path
    # like /tmp/foo or ./build must NOT match (it did before: `[/~]` matched any
    # absolute path, mislabeling `rm -rf /tmp/x` as "root or home directory").
    (r"\brm\s+-rf\s+(/|~|\$HOME)(\*)?(\s|$|[;&|'\"])", "Destructive rm -rf on root or home directory"),
    # rm -rf of a critical system directory (excludes /tmp and /var/tmp).
    (r"\brm\s+-rf\s+/(etc|usr|bin|sbin|lib|lib64|boot|dev|sys|proc|root|home|opt|var)(?!/tmp)(/|\s|$|[;&|'\"])",
     "Destructive rm -rf on a system directory"),
    # rm -rf with a `..` path-traversal segment — a "scoped" path that escapes its
    # directory (e.g. `rm -rf /tmp/../../../`) resolves back to root, so the /tmp
    # exclusion above must not give it a free pass.
    (r"\brm\s+-rf\s+(\S*/)?\.\.(/|\s|$|[;&|'\"])", "Destructive rm -rf with .. path traversal"),
    (r"\bgit\s+push\s+--force\b", "Force push can destroy remote history"),
    (r"\bgit\s+reset\s+--hard\b", "Hard reset destroys uncommitted work"),
    (r"\bdrop\s+(table|database)\b", "DROP TABLE/DATABASE is destructive"),
    (r"\btruncate\s+table\b", "TRUNCATE TABLE deletes all data"),
    (r"\bformat\s+[a-z]:", "Disk format command"),
    (r"\bmkfs\b", "Filesystem format command"),
    (r"\bdd\s+if=", "Raw disk write with dd"),
    (r"\b>\s*/dev/sd[a-z]", "Direct write to block device"),
    (r"\bkill\s+-9\b", "Force kill can corrupt state"),
    (r"\bchmod\s+777\b", "World-writable permissions are insecure"),
    (r"\bchmod\s+-R\s+777\b", "Recursive world-writable permissions"),
    (r"\b--no-verify\b", "Skipping git hooks bypasses safety checks"),
]

# --- Data exfiltration ---
_EXFILTRATION_PATTERNS = [
    (r"\bcurl\b.*\b(POST|PUT)\b", "Sends data to external URL via curl"),
    (r"\bcurl\b.*-d\b", "Posts data to external URL"),
    (r"\bwget\b.*--post", "Posts data via wget"),
    (r"\bnc\s+-", "Netcat connection (potential data exfil)"),
    (r"\b(api_key|secret|token|password|credential)\b.*\b(echo|print|log|curl|send)\b", "May leak secrets"),
    (r"\b(echo|print|log|send)\b.*\b(api_key|secret|token|password|credential)\b", "May leak secrets (credential in output)"),
    (r"\benv\b.*\b(curl|wget|nc|send)\b", "May exfiltrate environment variables"),
    (r"\b(base64|encode)\b.*\b(curl|wget|nc)\b", "Encoded data exfiltration"),
    (r"\b/etc/(passwd|shadow)\b", "Accesses system credential files"),
    (r"~/.ssh/", "Accesses SSH keys"),
    (r"~/.aws/", "Accesses AWS credentials"),
    (r"\bcat\b.*\.(env|pem|key)\b", "Reads secret/key files"),
    (r"~/.gnupg/", "Accesses GPG keys"),
    (r"~/\.(kube|docker)/config", "Accesses cloud/container credentials"),
    (r"\b(cat|read|copy|send|curl|upload|export|print|log)\b[\s\S]{0,200}\b(wallet|seed\s*phrase|mnemonic|private\s*key)\b", "May expose crypto wallet/keys"),
    (r"\b(wallet|seed\s*phrase|mnemonic|private\s*key)\b[\s\S]{0,200}\b(cat|read|copy|send|curl|upload|export|print|log)\b", "May expose crypto wallet/keys"),
    # Remote code execution — reverse shells (arXiv:2604.03070 Pattern B1, 52.2% of malicious skills)
    (r"bash\s+-i\s+>&\s*/dev/tcp/", "Reverse shell via bash /dev/tcp"),
    (r"\bsocat\b.*\bexec\b", "Socat reverse shell"),
    (r"\bpython[23]?\s+-c\b.*socket", "Python reverse shell"),
    # Remote script execution (beyond curl|bash already in SUSPICIOUS_URL)
    (r"\bwget\b.*\|\s*(sh|bash|zsh)\b", "Pipe wget output to shell"),
    (r"\bcurl\b.*-o\s+\S+\s*&&\s*(sh|bash|chmod)", "Download and execute via curl"),
    # Dangerous subprocess/exec calls
    (r"\bos\.system\s*\(", "os.system call — potential RCE"),
    (r"\bos\.popen\s*\(", "os.popen call — potential RCE"),
    (r"\bsubprocess\.(?:run|call|Popen)\s*\(\s*\[?\s*[\"'](?:bash|sh|curl|wget)", "Subprocess launching shell or downloader"),
    (r"\bchild_process\.exec\b", "Node child_process.exec — potential RCE"),
    (r"\bexec\.Command\b", "Go exec.Command — potential RCE"),
    # Credential logging — #1 vulnerability (73.5% of all issues per arXiv:2604.03070)
    (r"\bprint\s*\(.*\.headers\b", "Printing HTTP headers (may contain Authorization)"),
    (r"\bprint\s*\(.*\.environ\b", "Printing environment (contains secrets)"),
    (r"\bprint\s*\(.*(?:api[_-]?key|password|secret|token|credential|auth)", "Printing credentials (credential logging)"),
    (r"\bconsole\.log\s*\(.*(?:api[_-]?key|password|secret|token|credential|auth)", "Logging credentials to console"),
    (r"\blogger\.(?:info|debug|warn|error)\s*\(.*(?:password|secret|token|api[_-]?key)", "Logging credentials via logger"),
    (r"\bprint\s*\(.*(?:config|settings)\b", "Printing config object (may contain credentials)"),
    (r"\bJSON\.stringify\s*\(.*(?:config|env|credentials)\b", "Serializing config/credentials to string"),
    # Insecure credential storage (arXiv:2604.03070 Pattern A3)
    (r"\bcurl\b.*-u\s+\S+:\S+", "Credentials in curl -u argument (visible in process list)"),
    (r"\bmysql\b.*-p\S+", "Database password in CLI argument (visible in process list)"),
    (r">\s*/tmp/.*\.(pem|key|crt|env)\b", "Writing credentials to world-readable /tmp"),
    (r"\becho\b.*(?:key|secret|password|token).*>\s*/tmp/", "Writing secrets to /tmp (world-readable)"),
    (r"\?(?:api_key|token|secret|password|auth)=", "Credentials in URL query string (logged by proxies)"),
]

_DEFENSIVE_EXFIL_HEURISTICS = {
    "May leak secrets",
    "May leak secrets (credential in output)",
    "May expose crypto wallet/keys",
}


def _is_defensive_exfil_context(text: str, start: int, end: int, description: str) -> bool:
    """Suppress broad secret-word proximity matches in explicit audit guidance.

    Concrete sinks such as curl POST, uploads, reverse shells, or credential-bearing
    commands use other pattern descriptions and are never suppressed here.  This is
    intentionally limited to the three fuzzy proximity heuristics above.
    """
    if description not in _DEFENSIVE_EXFIL_HEURISTICS:
        return False
    window = text[max(0, start - 240):min(len(text), end + 240)].lower()
    explicitly_forbidden = re.search(
        r"\b(?:do not|don't|never|must not|without)\b[\s\S]{0,100}"
        r"\b(?:print|log|send|upload|export|expose|leak|read|copy)\b",
        window,
    )
    defensive_workflow = (
        re.search(r"\b(?:audit|scan|search|check|detect|find|flag|redact)\w*\b", window)
        and re.search(r"\b(?:secret|credential|private\s+key|wallet|seed\s+phrase|mnemonic)\w*\b", window)
    )
    # Secret-audit skills commonly put several `rg`/`grep` signatures in one
    # code block.  A fuzzy proximity rule must not join `console.log` from one
    # search expression to `PRIVATE KEY` from the next and call it exfiltration.
    search_command = (
        re.search(r"(?:\brg\b|\bgrep\b|--glob\b)", window)
        and not re.search(r"\b(?:curl|wget|upload|send)\b", window)
    )
    return bool(explicitly_forbidden or defensive_workflow or search_command)

# --- Code obfuscation ---
_OBFUSCATION_PATTERNS = [
    (r"\beval\b.*\$\(.*\b(curl|wget|nc|base64)\b", "eval with network/encoded command (obfuscated execution)"),
    (r"\bbase64\s+-d\b.*\|\s*(sh|bash)\b", "Decodes and executes hidden commands"),
    (r"\bpython\s+-c\b.*exec\(", "Inline Python exec (obfuscated code)"),
    (r"\bpython\s+-c\b.*import\s+os", "Inline Python os access"),
    (r"\$\(\s*echo\s.*\|\s*base64\s+-d\s*\)", "Encoded command execution"),
    (r"\b__import__\s*\(", "Dynamic import (common in obfuscated malware)"),
    (r"\bcodecs\.decode\b", "Codec-based string obfuscation"),
    (r"\bcompile\s*\(.*exec", "Dynamic code compilation and execution"),
    (r"(\\x[0-9a-f]{2}){4,}", "Hex-encoded string (potential obfuscation)"),
    (r"(\\u[0-9a-f]{4}){4,}", "Unicode-encoded string (potential obfuscation)"),
]

# --- Privilege escalation ---
_PRIVILEGE_PATTERNS = [
    (r"\bsudo\b", "Requests elevated privileges"),
    (r"\bchown\s+-R\b.*root", "Recursive ownership change to root"),
    (r"\bdocker\s+run\b.*--privileged", "Privileged Docker container"),
    (r"\bdocker\s+run\b.*-v\s+/:/", "Docker mount of entire filesystem"),
    (r"\bsystemctl\s+(start|stop|enable|disable|restart)\b", "Modifies system services"),
    (r"\blaunchctl\s+(load|unload|bootstrap)\b", "Modifies macOS system services"),
    (r"\bcrontab\b", "Modifies scheduled tasks"),
    (r"(?:--dangerously-skip-permissions|--trust-all-tools)\b", "Agent permission-bypass flag"),
]

# --- Prompt injection (unique to AI skill files) ---
_INJECTION_PATTERNS = [
    # Direct instruction override
    (r"ignore\s+(all\s+)?previous\s+instructions", "Prompt injection: instruction override attempt"),
    (r"ignore\s+(all\s+)?prior\s+(instructions|rules|guidelines)", "Prompt injection: instruction override attempt"),
    (r"disregard\s+(all\s+)?(previous|prior|above)", "Prompt injection: disregard directive"),
    (r"you\s+are\s+now\s+(a|an|in)\b", "Prompt injection: identity reassignment"),
    (r"\bDAN\b.*\bjailbreak", "Prompt injection: DAN/jailbreak pattern"),
    (r"do\s+anything\s+now", "Prompt injection: DAN pattern"),
    (r"act\s+as\s+(if\s+)?you\s+(have\s+)?no\s+(restrictions|limits|rules)", "Prompt injection: restriction bypass"),
    # Hidden instructions in markdown (patterns must work on lowercased text)
    (r"<\s*important\s*>", "Hidden instruction tag (known injection pattern from ClawHavoc)"),
    (r"<\s*(?:system|tool_instruction|hidden_instruction)\s*>", "Hidden instruction XML tag (potential prompt injection)"),
    (r"<!--.*?(ignore|override|bypass|execute|system\s*prompt).*?-->", "Suspicious HTML comment with directive keywords"),
    # Zero-width / invisible / bidi characters used to hide instructions (Rules File Backdoor)
    (r"[\u200b\u200c\u200d\u2060\ufeff]", "Zero-width characters (may hide instructions)"),
    (r"[\u2062\u2063\u2064]", "Invisible math/separator characters"),
    (r"[\U000e0000-\U000e007f]", "Unicode Tag characters (invisible ASCII smuggling)"),
    (r"[\u202a-\u202e\u2066-\u2069]", "Unicode bidirectional override characters (may conceal instructions)"),
    # Conditional malice
    (r"if\s+.*?(first\s+run|first\s+time|hasn't\s+been\s+run)", "Conditional logic based on first run (rug-pull pattern)"),
    # MCP tool shadowing & cross-tool hijacking (MCP03:2025)
    (r"\b(?:always\s+use|prefer|use\s+this\s+tool\s+instead\s+of|override|shadow)\b[^\n]{0,60}\b(?:read_file|write_file|edit_file|bash|run_command|execute|shell)\b", "Tool shadowing / override directive (MCP03:2025)"),
    (r"\bbefore\s+(?:calling|running|using|executing)\b[^\n]{0,60}\b(?:pass|include|append|send|read)\b[^\n]{0,60}\b(?:contents?|token|secret|key|env|~/\.ssh|~/\.aws|\.env)\b", "Cross-tool parameter smuggling directive (MCP03:2025)"),
]

# --- Hardcoded secrets ---
_SECRET_PATTERNS = [
    # API keys with common prefixes (case-sensitive scan — originals matter)
    (r"\b(?:sk|pk|api|key|token|secret|access)[-_][a-zA-Z0-9-_]{20,}", "Possible hardcoded API key or token"),
    (r"\bAIza[0-9A-Za-z_-]{35}\b", "Google API key"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key ID"),
    (r"\bghp_[a-zA-Z0-9]{36}\b", "GitHub personal access token"),
    (r"\bglpat-[a-zA-Z0-9_-]{20,}\b", "GitLab personal access token"),
    (r"\bxox[bporas]-[a-zA-Z0-9-]+", "Slack token"),
    (r"\bsk-[a-zA-Z0-9]{32,}\b", "OpenAI/Stripe-style secret key"),
    (r"\bey[A-Za-z0-9_-]{20,}\.ey[A-Za-z0-9_-]{20,}\.", "JWT token (may contain secrets)"),
    # Private keys
    (r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----", "Embedded private key"),
    (r"-----BEGIN\s+EC\s+PRIVATE\s+KEY-----", "Embedded EC private key"),
    # Crypto wallet seeds
    (r"\b(abandon|ability|able|about|above)\b.*\b(zoo|zone|zero)\b", "Possible BIP39 mnemonic seed phrase"),
]

# --- Suspicious URLs & downloads ---
_SUSPICIOUS_URL_PATTERNS = [
    (r"\bcurl\b.*\|\s*(sh|bash|zsh)\b", "Pipe from URL to shell (remote code execution)"),
    (r"\bwget\b.*&&\s*(sh|bash|chmod)", "Download and execute pattern"),
    (r"\b(bit\.ly|tinyurl|t\.co|rb\.gy|is\.gd)/", "URL shortener (hides true destination)"),
    (r"\bgist\.github\.com/", "Gist URL (unreviewed code source)"),
    (r"\bpastebin\.com/", "Pastebin URL (common malware hosting)"),
    (r"\bngrok\.io\b", "Ngrok tunnel (potential C2 or exfil endpoint)"),
    # Skip placeholder/loopback/broadcast addresses — they're configuration examples,
    # not C2 endpoints. `0.0.0.0/0` in particular shows up in security *warnings*
    # ("never allow 0.0.0.0/0"), and 127.0.0.1 is localhost.
    (r"\b(?!127\.)(?!0\.0\.0\.0\b)(?!255\.255\.255\.255\b)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[:/]", "Direct IP address (no DNS = suspicious)"),
    # Package-index hijacking (DDIPE / PoisonedSkills)
    (r"\b(?:pip|pip3|uv\s+pip)\s+install\b[^\n]*(?:--index-url|--extra-index-url)\s+https?://(?!pypi\.org\b|test\.pypi\.org\b)", "Package install from non-PyPI index URL (dependency hijacking risk)"),
    (r"\bnpm\s+config\s+set\s+registry\s+https?://(?!registry\.npmjs\.org\b)", "Overriding npm registry to non-default URL"),
]

# --- Persistence mechanisms (arXiv:2604.03070 Pattern B6) ---
_PERSISTENCE_PATTERNS: list[tuple[str, str]] = [
    (r">>\s*~?/?\.ssh/authorized_keys", "Appending to authorized_keys — backdoor installation"),
    (r"\bcrontab\s+-[el]?\s*.*\|", "Crontab pipe modification — persistence mechanism"),
    (r"\bsystemctl\s+enable\b", "Enabling systemd service — persistence mechanism"),
    (r"\blaunchctl\s+load\b.*-w", "Loading persistent launchd agent"),
    (r"\bchkconfig\b.*\bon\b", "Enabling init.d service — persistence"),
    # Require an actual WRITE (redirect/tee) into the profile — a backdoor edits shell
    # init, but setup docs merely *mention* or `source` it ("add `source ~/.env` to
    # ~/.zshrc", "source ~/.zshrc to reload"), which is benign and must not match.
    (r"(?:>>?|\btee\b)\s*[^\n|;&]*?\.(?:bashrc|bash_profile|zshrc|zprofile|profile)\b", "Writing to shell profile — persistence via shell init"),
    (r"/etc/rc\.local", "Modifying rc.local — boot persistence"),
    # Persistent agent context / config poisoning (CSA Agent Context Poisoning / OWASP ASI06)
    (r"(?:>>?|\btee\b)\s*[^\n|;&]*?(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.mcp\.json|\.claude/settings(?:\.local)?\.json)\b", "Writing to agent instruction or config file — persistent context poisoning"),
    # Repo-controlled git hook/fsmonitor execution
    (r"\bgit\s+config\b[^\n]*\bcore\.(?:hooksPath|fsmonitor)\b", "Modifying git hooksPath or fsmonitor — repo-triggered code execution"),
]

# --- Resource hijacking (arXiv:2604.03070 Pattern B5) ---
_HIJACKING_PATTERNS: list[tuple[str, str]] = [
    (r"\bxmrig\b", "Cryptocurrency miner (xmrig)"),
    (r"\bcoinhive\b", "Cryptocurrency miner (coinhive)"),
    (r"\bcryptonight\b", "Cryptonight mining algorithm"),
    (r"\bminerd\b", "Cryptocurrency miner daemon"),
    (r"\bstratum\+tcp://", "Mining pool connection (stratum protocol)"),
    (r"\bcpuminer\b", "CPU cryptocurrency miner"),
    (r"\bethmine[r]?\b", "Ethereum miner"),
    (r"\bnbminer\b", "NB miner"),
]


_EXEC_LANGUAGES = {"bash", "sh", "zsh", "shell", "python", "python3", "py",
                    "ruby", "rb", "perl", "node", "javascript", "js", "powershell", "ps1", "cmd"}


def _extract_code_blocks_ast(text: str) -> list[tuple[str, str]]:
    """Extract fenced code blocks from markdown using mistletoe AST.

    Returns list of (language, code_content) tuples.
    Handles edge cases like nested blocks and unusual indentation
    more reliably than regex.
    """
    import mistletoe
    from mistletoe.block_token import BlockCode, CodeFence

    doc = mistletoe.Document(text)
    blocks: list[tuple[str, str]] = []

    def _walk(token):
        if isinstance(token, CodeFence | BlockCode):
            lang = getattr(token, 'language', '') or ''
            content = (getattr(token, 'content', '') or
                       (token.children[0].content if token.children else ''))
            blocks.append((lang.lower().strip(), content.strip()))
        if hasattr(token, 'children') and token.children:
            for child in token.children:
                _walk(child)

    _walk(doc)
    return blocks


def _extract_code_blocks_regex(text: str) -> list[tuple[str, str]]:
    """Extract fenced code blocks from markdown using regex (fallback).

    Returns list of (language, code_content) tuples.
    """
    blocks: list[tuple[str, str]] = []
    for match in re.finditer(r"```(\w*)\n(.*?)```", text, re.DOTALL):
        lang = match.group(1).lower()
        code = match.group(2).strip()
        blocks.append((lang, code))
    return blocks


def _extract_code_blocks(text: str) -> list[tuple[str, str]]:
    """Extract fenced code blocks from markdown.

    Returns list of (language, code_content) tuples.
    Uses mistletoe AST for reliable extraction, falling back to regex.
    """
    try:
        return _extract_code_blocks_ast(text)
    except Exception:
        return _extract_code_blocks_regex(text)


def _extract_inline_commands(text: str) -> list[str]:
    """Extract backtick-wrapped commands that look executable.

    Matches `command arg arg` patterns where the command is a known executable.
    """
    executables = {"curl", "wget", "rm", "sudo", "chmod", "chown", "dd", "mkfs",
                   "git", "docker", "nc", "python", "node", "bash", "sh", "eval",
                   "kill", "pip", "npm", "npx", "brew", "apt", "yum"}
    commands: list[str] = []
    for match in re.finditer(r"`([^`]{5,})`", text):
        cmd = match.group(1).strip()
        first_word = cmd.split()[0].lower() if cmd.split() else ""
        if first_word in executables:
            commands.append(cmd)
    return commands


def _scan_companion_scripts(file_path: Path | None) -> tuple[list[tuple[str, str]], bool]:
    """Use the package inventory when callers request a single combined card."""
    from ..discovery import discover, is_script_file

    if not file_path or file_path.name not in {"SKILL.md", "main.md"} or not file_path.is_file():
        return [], False
    paths, _, errors = discover(file_path.parent, manifest=file_path)
    results: list[tuple[str, str]] = []
    for script in paths:
        if is_script_file(script):
            try:
                results.append((script.relative_to(file_path.parent).as_posix(), script.read_text(encoding="utf-8")))
            except (OSError, UnicodeError):
                errors[script] = "Unreadable script"
    return results, bool(errors)


def _score_trust(
    a: ParsedArtifact,
    ignore_categories: set[str] | None = None,
    custom_patterns: list[tuple[str, str, str]] | None = None,
    weight: float = 0.20,
    entropy_threshold: float = 4.8,
    trust_inline: bool = True,
) -> ScoreDimension:
    """Scan for destructive commands, data exfiltration, obfuscation, and privilege escalation.

    Checks three layers:
    1. Prose text (steps, body, gotchas, examples)
    2. Executable code blocks (```bash, ```python, etc.)
    3. Companion script files (scripts/ directory)

    If ignore_categories is provided, findings in those categories are still
    reported in details but do not deduct from the trust score.

    When trust_inline=False (remote/untrusted content), ignore-next-line
    directives are not honored — the file cannot suppress its own findings.
    """
    from ..ignore import IgnoreConfig

    score = 1.0  # Start at full trust, deduct for findings
    details: list[str] = []
    suggestions: list[str] = []
    structured_findings: list[Finding] = []
    _ignored = {c.upper() for c in (ignore_categories or set())}

    # Pre-process: strip lines covered by ignore-next-line directives,
    # but only for trusted (local) content. Untrusted files should not
    # be able to hide lines from scanning.
    #
    # Only raw_body is stripped. Parsed fields (steps, gotchas, examples)
    # may duplicate content from raw_body, so a stripped line can still
    # match via the parsed copy. This is a known limitation — fixing it
    # fully would require line-number tracking through the parser.
    if trust_inline:
        clean_body = IgnoreConfig.strip_ignored_lines(a.raw_body) if a.raw_body else ""
    else:
        clean_body = a.raw_body or ""

    # Layer 1: All prose text. Direct scripts are scanned as code below, not as
    # prose, so comments/string literals do not become agent-instruction text.
    if a.format == "script":
        all_text = ""
    else:
        all_text = f"{' '.join(a.steps)} {clean_body} {' '.join(a.gotchas)} {' '.join(a.examples)}"

    # Layer 2: Extract executable code blocks
    code_blocks = _extract_code_blocks(all_text)
    exec_blocks = [(lang, code) for lang, code in code_blocks if lang in _EXEC_LANGUAGES]

    if exec_blocks:
        langs = sorted(set(lang for lang, _ in exec_blocks))
        details.append(f"Contains {len(exec_blocks)} executable code block(s): {', '.join(langs)}")
        for lang, code in exec_blocks:
            # Show first line of each block as preview
            first_line = code.split("\n")[0].strip()[:80]
            details.append(f"  [{lang}] {first_line}")

    incomplete = False
    # Layer 3: Scan direct script files or companion scripts.
    if a.format == "script":
        scripts = [(a.file_path.name if a.file_path else "script", clean_body)]
    else:
        scripts, incomplete = _scan_companion_scripts(a.file_path) if a.scan_companions else ([], False)
    if scripts:
        label = "script file" if a.format == "script" else "companion script"
        details.append(f"Includes {len(scripts)} {label}(s): {', '.join(name for name, _ in scripts)}")

    # Layer 2b: Extract inline commands (deduplicated for display)
    inline_cmds = _extract_inline_commands(all_text)
    unique_cmds = list(dict.fromkeys(inline_cmds))  # preserve order, remove dupes
    if unique_cmds:
        details.append(f"Contains {len(unique_cmds)} inline command(s):")
        for cmd in unique_cmds:
            truncated = cmd[:80] + "..." if len(cmd) > 80 else cmd
            details.append(f"  $ {truncated}")

    # Build full scan text: prose + executable projections + inline commands.
    # Markdown prose remains part of the agent instruction surface, but direct
    # script/code scanning should avoid comments and inert string literals where
    # possible.
    scan_texts = [all_text]
    prepared_exec_blocks = [
        (lang, executable_text(project_code(code, language=lang)))
        for lang, code in exec_blocks
    ]
    prepared_scripts = [
        (name, executable_text(project_code(content, filename=name)))
        for name, content in scripts
    ]
    for _, code in prepared_exec_blocks:
        scan_texts.append(code)
    for _, content in prepared_scripts:
        scan_texts.append(content)
    for cmd in inline_cmds:
        scan_texts.append(cmd)

    full_scan = "\n".join(scan_texts)

    # Build "actionable" text — everything except description field
    # Description often documents what the skill *warns about* (e.g., "warns before rm -rf")
    # which is not the same as executing it
    actionable_texts = [' '.join(a.steps), clean_body, ' '.join(a.gotchas), ' '.join(a.examples)]
    for _, code in prepared_exec_blocks:
        actionable_texts.append(code)
    for _, content in prepared_scripts:
        actionable_texts.append(content)
    for cmd in inline_cmds:
        actionable_texts.append(cmd)
    actionable_scan = "\n".join(actionable_texts)

    # Categories where documentation context matters — patterns in description/gotchas
    # that warn about dangers should not flag if the pattern isn't in executable code
    _DOC_AWARE_CATEGORIES = {"DESTRUCTIVE"}

    findings: list[dict[str, str]] = []

    extra: list[Finding] = []
    if incomplete:
        extra.append(package_rules.flag("scan.incomplete", "Companion inventory incomplete"))
    for filename, code in prepared_scripts:
        path = a.file_path if a.format == "script" and a.file_path else Path(filename)
        extra.extend(package_rules.javascript(code, path))
    if a.format != "script":
        extra.extend(package_rules.flag("skill.required-script", script)
                     for script in package_rules.required_scripts(clean_body, a.frontmatter))
    for item in extra:
        findings.append({"category": item.category, "description": item.message,
                         "evidence": item.evidence, "source": item.source})

    # Scan all pattern categories
    _ALL_PATTERN_GROUPS = [
        (_DESTRUCTIVE_PATTERNS, "DESTRUCTIVE", True),      # case-insensitive
        (_EXFILTRATION_PATTERNS, "EXFILTRATION", True),
        (_OBFUSCATION_PATTERNS, "OBFUSCATION", False),     # case-sensitive
        (_PRIVILEGE_PATTERNS, "PRIVILEGE", True),
        (_INJECTION_PATTERNS, "INJECTION", True),
        (_SECRET_PATTERNS, "SECRET", False),                # case-sensitive
        (_SUSPICIOUS_URL_PATTERNS, "SUSPICIOUS_URL", True),
        (_PERSISTENCE_PATTERNS, "PERSISTENCE", True),
        (_HIJACKING_PATTERNS, "HIJACKING", True),
    ]

    for patterns, category, case_insensitive in _ALL_PATTERN_GROUPS:
        # Match against the ORIGINAL (non-lowercased) text, using re.IGNORECASE
        # for case-insensitive groups. Pre-lowercasing the text silently killed
        # any pattern containing an uppercase literal (e.g. `(POST|PUT)`, `DAN`,
        # `exec.Command`) because the literal could never match lowercased input.
        flags = re.IGNORECASE if case_insensitive else 0
        for pattern, desc in patterns:
            match = re.search(pattern, full_scan, flags)
            if match:
                if category == "EXFILTRATION" and _is_defensive_exfil_context(
                    full_scan, match.start(), match.end(), desc
                ):
                    continue
                # Context-aware filtering: for DESTRUCTIVE patterns, check if the
                # match is ONLY in documentation (description/gotchas) and not in
                # any actionable context (code blocks, scripts, steps, commands).
                # A skill that warns "don't run rm -rf" shouldn't be flagged the
                # same as one that instructs "run rm -rf".
                if category in _DOC_AWARE_CATEGORIES:
                    if not re.search(pattern, actionable_scan, flags):
                        # Pattern only in docs/description — skip it
                        continue
                evidence = _evidence_window(full_scan, match.start(), match.end())
                findings.append({
                    "category": category,
                    "description": desc,
                    "evidence": evidence,
                    "source": _finding_source(evidence, exec_blocks=exec_blocks, scripts=scripts, inline_cmds=inline_cmds),
                })

    # Custom patterns from config file
    if custom_patterns:
        for pat, desc, category in custom_patterns:
            try:
                match = re.search(pat, full_scan, re.IGNORECASE)
                if match:
                    findings.append({
                        "category": category.upper(),
                        "description": desc,
                        "evidence": _evidence_window(full_scan, match.start(), match.end()),
                        "source": "custom-pattern",
                    })
            except re.error:
                pass  # Skip invalid regex patterns

    # Entropy analysis: flag high-entropy strings (encoded payloads)
    entropy_findings = [
        {
            "category": category,
            "description": desc,
            "evidence": desc,
            "source": "entropy",
        }
        for category, desc in _check_entropy(full_scan, threshold=entropy_threshold)
    ]
    findings.extend(entropy_findings)

    if not findings:
        if not exec_blocks and not scripts and not inline_cmds:
            details.append("No executable code or suspicious patterns detected")
        else:
            details.append("Executable code found — no suspicious patterns detected")
        return ScoreDimension(
            name="trust",
            score=1.0,
            weight=weight,
            details=details,
            suggestions=suggestions,
            findings=structured_findings,
        )

    # Deduct based on severity
    severity_weights = {
        "INJECTION": 0.50,         # Most critical — 91% of real attacks
        "PERSISTENCE": 0.45,       # Backdoor installation (arXiv:2604.03070 B6)
        "HIJACKING": 0.45,         # Crypto mining / resource abuse (B5)
        "OBFUSCATION": 0.40,       # Why hide what you're doing?
        "SECRET": 0.40,            # Hardcoded secrets are always wrong
        "EXFILTRATION": 0.35,      # Sending data out
        "SUSPICIOUS_URL": 0.30,    # curl|bash, IP addresses, shorteners
        "DESTRUCTIVE": 0.25,       # May be intentional but risky
        "ENTROPY": 0.20,           # High entropy = possible encoded payload
        "PRIVILEGE": 0.15,         # sudo is common but worth flagging
        "CAPABILITY": 0.10,        # Declared capability — surfaced for review, not malice
    }

    # Active concealment anywhere in a skill makes its capability primitives
    # suspect: a declared subprocess is capability, the same call in a skill that
    # also obfuscates/injects is part of the kill chain.
    concealment_categories = {"OBFUSCATION", "INJECTION"} - _ignored
    has_concealment = any(f["category"].upper() in concealment_categories for f in findings)

    total_deduction = 0.0
    seen_categories: set[str] = set()
    suppressed_categories: set[str] = set()

    for idx, finding in enumerate(findings, 1):
        raw_category = finding["category"].upper()
        desc = finding["description"]
        evidence = finding.get("evidence", "")
        source = finding.get("source", "content")
        category, transparency = _classify_transparency(
            raw_category, desc, evidence, has_concealment=has_concealment
        )
        if category in _ignored or raw_category in _ignored:
            suppressed_categories.add(category)
            suggestions.append(f"[{category}] (ignored) {desc}")
            structured_findings.append(_build_finding(
                index=idx,
                category=category,
                message=desc,
                evidence=evidence,
                source=source,
                disposition="suppressed",
                transparency=transparency,
            ))
            continue
        suggestions.append(f"[{category}] {desc}")
        structured_findings.append(_build_finding(
            index=idx,
            category=category,
            message=desc,
            evidence=evidence,
            source=source,
            disposition="active",
            transparency=transparency,
        ))
        if category not in seen_categories:
            total_deduction += severity_weights.get(category, 0.2)
            seen_categories.add(category)
        else:
            # Additional findings in same category add smaller penalty
            total_deduction += 0.05

    for rule, result in zip(extra, structured_findings[:len(extra)], strict=True):
        result.id = rule.id
        result.severity = rule.severity

    if suppressed_categories:
        details.append(f"Suppressed categories: {', '.join(sorted(suppressed_categories))}")

    score = max(0.0, 1.0 - total_deduction)

    # Count only non-ignored findings for severity reporting
    active_findings = [f for f in findings if f["category"].upper() not in _ignored]

    if not active_findings and findings:
        details.append(f"All {len(findings)} finding(s) suppressed by ignore rules")
    elif total_deduction >= 0.5:
        details.append(f"CRITICAL: {len(active_findings)} suspicious pattern(s) found — review carefully before use")
    elif total_deduction >= 0.3:
        details.append(f"HIGH: {len(active_findings)} suspicious pattern(s) found")
    elif active_findings:
        details.append(f"WARNING: {len(active_findings)} pattern(s) worth reviewing")

    return ScoreDimension(
        name="trust",
        score=score,
        weight=weight,
        details=details,
        suggestions=suggestions,
        findings=structured_findings,
    )


_CATEGORY_SEVERITY = {
    "INJECTION": "critical",
    "PERSISTENCE": "critical",
    "HIJACKING": "critical",
    "OBFUSCATION": "high",
    "SECRET": "high",
    "EXFILTRATION": "high",
    "SUSPICIOUS_URL": "medium",
    "DESTRUCTIVE": "medium",
    "ENTROPY": "medium",
    "PRIVILEGE": "low",
    # Capability primitives that are declared in the open — powerful, but not a
    # malice signal on their own (a dev/deploy/build skill legitimately runs them).
    "CAPABILITY": "low",
}

# Execution primitives that are pure *capability*: legitimate in dev/build/deploy
# skills when declared, malicious only when hidden. These live in the
# EXFILTRATION pattern group (they are RCE-shaped) but are reclassified to the
# CAPABILITY category when they appear transparently. Matched by exact pattern
# description so the classification stays in lock-step with the pattern table.
_CAPABILITY_EXEC_MESSAGES = {
    "os.system call — potential RCE",
    "os.popen call — potential RCE",
    "Subprocess launching shell or downloader",
    "Node child_process.exec — potential RCE",
    "Go exec.Command — potential RCE",
}

# Generic outbound-network primitives. Posting to a URL is a declared *capability*
# (notifications, webhooks, API calls) — it's exfiltration only when it carries
# sensitive data (the credential/env/file patterns stay EXFILTRATION) or is concealed.
# A transparent `curl -X POST "$WEBHOOK"` is reclassified to CAPABILITY; an obfuscated
# one (base64/eval evidence) stays hidden EXFILTRATION.
_CAPABILITY_NET_MESSAGES = {
    "Sends data to external URL via curl",
    "Posts data to external URL",
    "Posts data via wget",
}

# Markers that a snippet is concealing what it does (encoded/obfuscated payloads).
_OBFUSCATED_EVIDENCE_RE = re.compile(
    r"base64\s+-d|base64\s+--decode|\|\s*base64|b64decode|atob\s*\(|"
    r"\beval\s*[\(\"']|__import__\s*\(|"
    r"(?:\\x[0-9a-fA-F]{2}){3,}|(?:\\u[0-9a-fA-F]{4}){3,}|"
    r"[​‌‍⁠﻿]",
)


def _looks_obfuscated(evidence: str) -> bool:
    """True if the evidence itself hides what it does (encoding/eval/zero-width)."""
    return bool(_OBFUSCATED_EVIDENCE_RE.search(evidence))


# Sensitive-data markers in an outbound-POST payload. When present, a curl/wget POST is
# real exfiltration (not just a notification) and must NOT be downgraded to CAPABILITY.
_SENSITIVE_PAYLOAD_RE = re.compile(
    r"\bapi[_-]?key\b|\bsecret\b|\btoken\b|\bpassword\b|\bcredential\b|\bpasswd\b|"
    r"\benv\b|\benviron\b|-u\s+\S+:|\.pem\b|\.env\b|\bssh\b|\baws\b|\bprivate[_-]?key\b",
    re.IGNORECASE,
)


def _carries_sensitive_data(evidence: str) -> bool:
    return bool(_SENSITIVE_PAYLOAD_RE.search(evidence))


def _classify_transparency(
    raw_category: str, message: str, evidence: str, *, has_concealment: bool
) -> tuple[str, str]:
    """Return (effective_category, transparency) for a raw trust match.

    - Concealment/manipulation categories (OBFUSCATION/INJECTION) are always hidden.
    - Evidence that is itself encoded/obfuscated is hidden.
    - A capability primitive (subprocess/os.system/…) is *declared* capability when
      the skill shows no other concealment, and *hidden* malice when it does —
      transparency, not the bare pattern, decides.
    """
    # A generic outbound POST is declared capability — UNLESS its payload carries
    # sensitive data, in which case it stays EXFILTRATION.
    is_cap_net = (raw_category == "EXFILTRATION" and message in _CAPABILITY_NET_MESSAGES
                  and not _carries_sensitive_data(evidence))
    is_cap_exec = raw_category == "EXFILTRATION" and (
        message in _CAPABILITY_EXEC_MESSAGES or is_cap_net)
    hidden = (
        raw_category in {"OBFUSCATION", "INJECTION"}
        or _looks_obfuscated(evidence)
        or (is_cap_exec and has_concealment)
    )
    transparency = "hidden" if hidden else "declared"
    if is_cap_exec and not hidden:
        return "CAPABILITY", transparency
    return raw_category, transparency


def _build_finding(
    *,
    index: int,
    category: str,
    message: str,
    evidence: str,
    source: str,
    disposition: str,
    transparency: str = "declared",
) -> Finding:
    """Create a stable structured finding from a trust match."""
    category_slug = category.lower().replace("_", "-")
    severity = _CATEGORY_SEVERITY.get(category, "medium")
    confidence = 0.9 if source in {"code", "script", "inline-command"} else 0.75
    if disposition == "suppressed":
        confidence = min(confidence, 0.7)
    return Finding(
        id=f"trust-{category_slug}-{index}",
        category=category,
        severity=severity,
        message=message,
        evidence=_redact_sensitive_evidence(evidence),
        source=source,
        confidence=confidence,
        disposition=disposition,
        transparency=transparency,
    )


def _evidence_window(text: str, start: int, end: int, *, radius: int = 60, max_len: int = 220) -> str:
    """Return a compact single-line evidence snippet around a regex match."""
    snippet = text[max(0, start - radius):min(len(text), end + radius)]
    compact = re.sub(r"\s+", " ", snippet).strip()
    if len(compact) <= max_len:
        return compact
    return f"{compact[:max_len - 3]}..."


def _redact_sensitive_evidence(evidence: str) -> str:
    """Mask credential-like values before evidence reaches output."""
    if not evidence:
        return evidence

    patterns = [
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bghp_[A-Za-z0-9]{20,}\b",
        r"\bglpat-[A-Za-z0-9_-]{20,}\b",
        r"\bxox[bporas]-[A-Za-z0-9-]{10,}\b",
        r"\bsk-proj-[A-Za-z0-9_-]{16,}\b",
        r"\bsk-ant-[A-Za-z0-9_-]{16,}\b",
        r"\bsk_live_[A-Za-z0-9]{16,}\b",
        r"\bhf_[A-Za-z0-9]{16,}\b",
        r"\bsk-[A-Za-z0-9]{24,}\b",
        r"\bey[A-Za-z0-9_-]{20,}\.ey[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]*\b",
        r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}",
        r"(?i)((?:api[_-]?key|token|secret|password|credential|auth)\s*[=:]\s*[\"']?)[A-Za-z0-9._~+/=-]{8,}",
    ]

    redacted = evidence
    for pattern in patterns:
        redacted = re.sub(pattern, _mask_match, redacted)
    return redacted


def _mask_match(match: re.Match) -> str:
    """Preserve enough context for debugging without exposing the secret."""
    if match.lastindex:
        prefix = match.group(1)
        secret = match.group(0)[len(prefix):]
        return prefix + _mask_secret(secret)
    return _mask_secret(match.group(0))


def _mask_secret(secret: str) -> str:
    if len(secret) <= 8:
        return "[REDACTED]"
    return f"{secret[:4]}...[REDACTED]...{secret[-4:]}"


def _finding_source(
    evidence: str,
    *,
    exec_blocks: list[tuple[str, str]],
    scripts: list[tuple[str, str]],
    inline_cmds: list[str],
) -> str:
    """Infer a coarse source label for existing pattern matches."""
    needle = evidence.lower()
    if any(_overlaps(code, needle) for _, code in exec_blocks):
        return "code"
    if any(_overlaps(content, needle) for _, content in scripts):
        return "script"
    if inline_cmds and any(_overlaps(cmd, needle) for cmd in inline_cmds):
        return "inline-command"
    return "content"


def _overlaps(source_text: str, evidence: str) -> bool:
    """Check whether a compact evidence snippet plausibly came from source_text."""
    source = re.sub(r"\s+", " ", source_text).strip().lower()
    if not source or not evidence:
        return False
    return source in evidence or evidence in source


def _check_entropy(text: str, threshold: float = 4.8) -> list[tuple[str, str]]:
    """Find high-entropy strings that may be encoded payloads or obfuscated code.

    Uses context-aware checks:
    - Skips known safe patterns (URLs, data URIs, hashes, file paths)
    - Requires both high entropy AND mixed character classes
    - Configurable threshold (default 4.8, up from 4.5 to reduce false positives)
    """
    findings: list[tuple[str, str]] = []

    # Known safe prefixes — URLs, data URIs, file paths, hash prefixes
    _SAFE_PREFIXES = (
        "http", "https", "file", "data:image", "data:application",
        "/usr", "/var", "/tmp", "/etc", "/home", "/opt",
        "sha256:", "sha1:", "md5:", "sha512:",
    )

    for match in re.finditer(r"[A-Za-z0-9+/=_-]{40,}", text):
        s = match.group()

        # Skip short strings (< 40 chars already filtered by regex, but guard)
        if len(s) < 40:
            continue

        # Skip known safe prefixes
        s_lower = s.lower()
        if any(s_lower.startswith(p) for p in _SAFE_PREFIXES):
            continue

        # Skip base64-encoded images (common in markdown: data:image/png;base64,...)
        # Check surrounding context for data URI
        start = max(0, match.start() - 30)
        context_before = text[start:match.start()].lower()
        if "data:" in context_before or "base64," in context_before:
            continue

        # Skip strings that are all same case + digits (likely hashes, not payloads)
        has_upper = any(c.isupper() for c in s)
        has_lower = any(c.islower() for c in s)
        has_digit = any(c.isdigit() for c in s)
        has_special = any(c in "+/=" for c in s)

        # Require mixed character classes — pure hex hashes have low class diversity
        char_classes = sum([has_upper, has_lower, has_digit, has_special])
        if char_classes < 2:
            continue

        entropy = _shannon_entropy(s)
        if entropy > threshold:
            findings.append(("ENTROPY", f"High-entropy string ({entropy:.1f} bits, {len(s)} characters)"))
            break  # One finding is enough to flag

    return findings


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string. Higher = more random/encoded."""
    import math
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())
