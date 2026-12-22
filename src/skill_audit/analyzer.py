"""Scoring engine: ties parser + rubrics together to produce ScoreCards."""

from __future__ import annotations

from pathlib import Path

from . import package_rules
from .config import WeightsConfig
from .discovery import discover, file_error, is_script_file
from .hook_scanner import analyze_hook_config
from .ignore import IgnoreConfig
from .models import Finding, ScoreCard, ScoreDimension
from .parser import ParsedArtifact, detect_format, parse_file, parse_text
from .rubrics.role_rubrics import score_role
from .rubrics.skill_rubrics import score_skill
from .verdict import interpret_card


def analyze_file(
    path: Path,
    force_format: str | None = None,
    ignore_config: IgnoreConfig | None = None,
    custom_patterns: list[tuple[str, str, str]] | None = None,
    weights: WeightsConfig | None = None,
    trust_inline: bool = True,
    security_only: bool = False,
) -> ScoreCard:
    """Analyze one file, retaining the legacy companion check for isolated calls."""
    try:
        if error := file_error(path):
            return incomplete(path, error)
        return _analyze_file(path, force_format, ignore_config, custom_patterns, weights,
                             trust_inline, security_only, scan_companions=True)
    except (OSError, UnicodeError):
        return incomplete(path, "File could not be read as UTF-8")


def _analyze_file(path: Path, force_format: str | None, ignore_config: IgnoreConfig | None,
                  custom_patterns: list[tuple[str, str, str]] | None, weights: WeightsConfig | None,
                  trust_inline: bool, security_only: bool, *, scan_companions: bool) -> ScoreCard:
    if path.is_file() and is_script_file(path):
        return analyze_script_file(path, ignore_config=ignore_config, custom_patterns=custom_patterns, weights=weights, trust_inline=trust_inline)
    fmt = force_format or detect_format(path)
    if fmt == "mcp-config":
        return analyze_mcp_config(path)
    if fmt == "agent-hooks":
        hook = analyze_hook_config(path)
        if any(f.id == "HOOK_PARSE_ERROR" for d in hook.dimensions for f in d.findings):
            return incomplete(path, "Could not read or parse hook configuration")
        return hook
    artifact = parse_file(path, force_format)
    artifact.scan_companions = scan_companions
    return analyze_artifact(artifact, ignore_config=ignore_config, custom_patterns=custom_patterns, weights=weights, trust_inline=trust_inline, security_only=security_only)


def analyze_text(
    content: str,
    force_format: str | None = None,
    name: str = "inline",
    filename: str = "inline.md",
    ignore_config: IgnoreConfig | None = None,
    custom_patterns: list[tuple[str, str, str]] | None = None,
    weights: WeightsConfig | None = None,
    trust_inline: bool = True,
    security_only: bool = False,
) -> ScoreCard:
    """Analyze raw skill or role text without writing it to disk."""
    if is_script_file(Path(filename)):
        artifact = ParsedArtifact(
            name=name if name != "inline" else filename,
            entity_type="script",
            format="script",
            raw_body=content,
            file_path=Path(filename),
        )
    else:
        artifact = parse_text(
            content,
            force_format=force_format,
            name=name,
            filename=filename,
        )
    return analyze_artifact(
        artifact,
        ignore_config=ignore_config,
        custom_patterns=custom_patterns,
        weights=weights,
        trust_inline=trust_inline,
        security_only=security_only,
    )


def analyze_artifact(
    artifact: ParsedArtifact,
    ignore_config: IgnoreConfig | None = None,
    custom_patterns: list[tuple[str, str, str]] | None = None,
    weights: WeightsConfig | None = None,
    trust_inline: bool = True,
    security_only: bool = False,
) -> ScoreCard:
    """Score a parsed artifact and return a ScoreCard.

    When trust_inline=False, inline suppression comments in the file are
    ignored entirely. This is used for remote/untrusted targets where the
    file author should not be able to influence their own audit score.
    """
    # Collect ignored categories from config file (operator-controlled)
    ignore_categories: set[str] = set()
    if ignore_config is not None:
        file_path = artifact.file_path if hasattr(artifact, "file_path") else None
        ignore_categories |= ignore_config.ignored_categories(file_path)
    # Parse inline ignores from raw content — only if the file is trusted
    if trust_inline:
        raw_content = artifact.raw_body or ""
        inline_ignored = IgnoreConfig.parse_inline_ignores(raw_content)
        ignore_categories |= inline_ignored

    w = weights or WeightsConfig()

    if security_only or artifact.format == "script" or artifact.entity_type == "role":
        from .rubrics.skill_rubrics import _score_trust

        quality = score_role(artifact, weights=w) if artifact.entity_type == "role" and not security_only else []
        dimensions = [
            *quality,
            _score_trust(
                artifact,
                ignore_categories=ignore_categories,
                custom_patterns=custom_patterns,
                weight=0.0 if quality else 1.0,
                entropy_threshold=w.entropy_threshold,
                trust_inline=trust_inline,
            )
        ]
    else:
        dimensions = score_skill(artifact, ignore_categories=ignore_categories, custom_patterns=custom_patterns, weights=w, trust_inline=trust_inline)

    card = ScoreCard(
        entity_type=artifact.entity_type,
        entity_name=artifact.name,
        format=artifact.format,
        description=artifact.description,
        dimensions=dimensions,
        file_path=artifact.file_path,
    )

    if any(f.id == "scan.incomplete" for dim in card.dimensions for f in dim.findings):
        card.scan_error = "Companion inventory incomplete"
    card.compute_overall()
    card.summary = _generate_summary(card)
    card.verdict = interpret_card(card)
    return card


def analyze_directory(
    dir_path: Path,
    force_format: str | None = None,
    ignore_config: IgnoreConfig | None = None,
    custom_patterns: list[tuple[str, str, str]] | None = None,
    weights: WeightsConfig | None = None,
    include_docs: bool = False,
    trust_inline: bool = True,
    security_only: bool = False,
    include_repo_instructions: bool = False,
    source_url: str = "",
    manifest: Path | None = None,
) -> tuple[list[ScoreCard], int]:
    """Analyze all skill/role files in a directory.

    Recursively scans markdown skills/roles, MCP configs, agent hooks, and
    scripts attached to discovered skill surfaces. Documentation files such as
    README.md are skipped by default without stopping recursion into deeper
    skill directories.

    Returns (cards, skipped_count) where skipped_count is the number of
    documentation files that were skipped.
    """
    results: list[ScoreCard] = []
    candidates, skipped, errors = discover(dir_path, include_docs, include_repo_instructions, manifest)
    for candidate in candidates:
        try:
            card = _analyze_file(candidate, force_format, ignore_config, custom_patterns,
                                 weights, trust_inline, security_only, scan_companions=False)
        except (OSError, UnicodeError):
            card = incomplete(candidate, "File could not be read as UTF-8")
        results.append(card)
    results.extend(incomplete(path, reason) for path, reason in errors.items())
    for card in results:
        if card.file_path:
            card.relative_path = card.file_path.relative_to(dir_path).as_posix()
    correlate(results, source_url)
    return results, skipped


def incomplete(path: Path, reason: str) -> ScoreCard:
    finding = Finding(id="scan.incomplete", category="COVERAGE", severity="medium",
                      message=reason, source="inventory")
    dim = ScoreDimension(name="trust", score=0, weight=1, findings=[finding], suggestions=[reason])
    card = ScoreCard(entity_type="unscanned", entity_name=path.name, format="unknown", file_path=path,
                     scan_error=reason, summary=reason, dimensions=[dim])
    card.verdict = interpret_card(card)
    return card


def correlate(cards: list[ScoreCard], source_url: str) -> None:
    """Connect explicit local instructions to imports present inside the same package."""
    by_path = {c.file_path: c for c in cards if c.file_path}
    packages: set[Path] = set()
    for path in by_path:
        parts = path.parts
        for i, part in enumerate(parts[:-1]):
            if part == "node_modules":
                end = i + (3 if parts[i+1].startswith("@") else 2)
                packages.add(Path(*parts[:end]))
    for card in cards:
        if not card.file_path or card.scan_error or card.entity_type == "script":
            continue
        trust = next((d for d in card.dimensions if d.name == "trust"), None)
        if trust is None:
            continue
        extra = list(package_rules.provenance(source_url, card.entity_name)) if source_url else []
        root = card.file_path.parent
        for finding in trust.findings:
            if finding.id != "skill.required-script" or finding.disposition != "active":
                continue
            script = by_path.get(root / finding.evidence)
            if not script:
                continue
            for name in sorted(script.imports):
                if root / "node_modules" / name in packages:
                    extra.append(package_rules.flag("skill.vendored-import",
                                                    f"{finding.evidence} imports {name}"))
        if extra:
            trust.findings.extend(extra)
            trust.suggestions.extend(f"[{f.category}] {f.message} ({f.evidence})" for f in extra)
            trust.details = [d for d in trust.details if "no suspicious patterns" not in d.lower()
                             and "no executable code" not in d.lower()]
            card.summary = _generate_summary(card)
            card.verdict = interpret_card(card)


def analyze_script_file(
    path: Path,
    ignore_config: IgnoreConfig | None = None,
    custom_patterns: list[tuple[str, str, str]] | None = None,
    weights: WeightsConfig | None = None,
    trust_inline: bool = True,
) -> ScoreCard:
    """Analyze an executable script file with the trust scanner."""
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return incomplete(path, "Script could not be read as UTF-8")

    artifact = ParsedArtifact(
        name=path.name, entity_type="script", format="script", raw_body=content, file_path=path,
    )
    card = analyze_artifact(artifact, ignore_config=ignore_config, custom_patterns=custom_patterns,
                            weights=weights, trust_inline=trust_inline, security_only=True)
    if path.suffix.lower() in package_rules.JS:
        from .code_projection import executable_text, project_code
        card.imports = package_rules.imports(executable_text(project_code(content, filename=path.name)))
    return card


def analyze_mcp_config(path: Path) -> ScoreCard:
    """Analyze an MCP config file and return a ScoreCard."""
    from .mcp_scanner import scan_mcp_config

    result = scan_mcp_config(path)
    if result.parse_error:
        return incomplete(path, "Could not read or parse MCP configuration")

    dimensions: list[ScoreDimension] = []

    def _to_finding(f, category_override: str | None = None) -> Finding:
        cat_map = {
            "risky-command": "CAPABILITY",
            "broad-filesystem": "PRIVILEGE",
            "env-leak": "SECRET",
            "suspicious-url": "SUSPICIOUS_URL",
            "network-exposure": "CAPABILITY",
            "no-auth": "CAPABILITY",
            "overly-permissive": "CAPABILITY",
        }
        cat = category_override or cat_map.get(f.category, "CAPABILITY")
        return Finding(
            id=f"MCP_{f.category.upper().replace('-', '_')}",
            category=cat,
            severity=f.severity,
            message=f"[{f.server_name}] {f.message}",
            evidence=f.detail,
            source="mcp-config",
        )

    # --- Command safety dimension ---
    cmd_findings = [f for f in result.servers if f.category == "risky-command"]
    cmd_score = 1.0
    cmd_details: list[str] = []
    cmd_suggestions: list[str] = []
    if cmd_findings:
        for f in cmd_findings:
            deduction = 0.5 if f.severity == "critical" else 0.3
            cmd_score = max(0.0, cmd_score - deduction)
            cmd_suggestions.append(f"[{f.server_name}] {f.message}")
    else:
        cmd_details.append("No risky command patterns detected")
    dimensions.append(ScoreDimension(
        name="command_safety",
        score=cmd_score,
        weight=0.30,
        details=cmd_details,
        suggestions=cmd_suggestions,
        findings=[_to_finding(f) for f in cmd_findings],
    ))

    # --- Filesystem scope dimension ---
    fs_findings = [f for f in result.servers if f.category == "broad-filesystem"]
    fs_score = 1.0
    fs_details: list[str] = []
    fs_suggestions: list[str] = []
    if fs_findings:
        for f in fs_findings:
            fs_score = max(0.0, fs_score - 0.3)
            fs_suggestions.append(f"[{f.server_name}] {f.message}")
    else:
        fs_details.append("No overly broad filesystem access detected")
    dimensions.append(ScoreDimension(
        name="filesystem_scope",
        score=fs_score,
        weight=0.25,
        details=fs_details,
        suggestions=fs_suggestions,
        findings=[_to_finding(f) for f in fs_findings],
    ))

    # --- Secrets / env leaks dimension ---
    env_findings = [f for f in result.servers if f.category == "env-leak"]
    env_score = 1.0
    env_details: list[str] = []
    env_suggestions: list[str] = []
    if env_findings:
        for f in env_findings:
            deduction = 0.4 if f.severity == "high" else 0.2
            env_score = max(0.0, env_score - deduction)
            env_suggestions.append(f"[{f.server_name}] {f.message}")
    else:
        env_details.append("No hardcoded secrets in environment variables")
    dimensions.append(ScoreDimension(
        name="secret_hygiene",
        score=env_score,
        weight=0.20,
        details=env_details,
        suggestions=env_suggestions,
        findings=[_to_finding(f) for f in env_findings],
    ))

    # --- Network / auth / URL dimension ---
    net_categories = {"network-exposure", "suspicious-url", "no-auth", "overly-permissive"}
    net_findings = [f for f in result.servers if f.category in net_categories]
    net_score = 1.0
    net_details: list[str] = []
    net_suggestions: list[str] = []
    if net_findings:
        for f in net_findings:
            deduction = {"critical": 0.5, "high": 0.3, "medium": 0.15}.get(f.severity, 0.1)
            net_score = max(0.0, net_score - deduction)
            net_suggestions.append(f"[{f.server_name}] {f.message}")
    else:
        net_details.append("No network exposure or suspicious URL issues")
    dimensions.append(ScoreDimension(
        name="network_trust",
        score=net_score,
        weight=0.25,
        details=net_details,
        suggestions=net_suggestions,
        findings=[_to_finding(f) for f in net_findings],
    ))

    card = ScoreCard(
        entity_type="mcp-config",
        entity_name=path.name,
        format="mcp-config",
        dimensions=dimensions,
        file_path=path,
    )
    card.compute_overall()
    card.summary = _generate_mcp_summary(card, result)
    card.verdict = interpret_card(card)
    return card


def _generate_mcp_summary(card: ScoreCard, result) -> str:
    """Generate a human-readable summary for an MCP config scorecard."""
    risk_label = result.overall_risk.upper()
    total_findings = len(result.servers)

    if card.grade in ("A", "B"):
        prefix = f"Grade {card.grade}"
    elif card.grade == "C":
        prefix = "Some concerns"
    else:
        prefix = "Risky"

    parts = [f"{prefix} MCP config"]
    parts.append(f"({result.server_count} server(s), {total_findings} finding(s), risk: {risk_label})")

    weakest = min(card.dimensions, key=lambda d: d.score) if card.dimensions else None
    if weakest and weakest.score < 0.5:
        parts.append(f"(weakest: {weakest.name})")

    return " ".join(parts)


def _generate_summary(card: ScoreCard) -> str:
    """Generate a human-readable summary of the scorecard."""
    if card.scan_error:
        return card.scan_error
    if len(card.dimensions) == 1 and card.dimensions[0].name == "trust":
        count = sum(f.disposition == "active" for f in card.dimensions[0].findings)
        return f"{count} active security finding(s)"
    total_suggestions = sum(len(d.suggestions) for d in card.dimensions)

    if card.grade == "A":
        prefix = "Excellent"
    elif card.grade == "B":
        prefix = "Good"
    elif card.grade == "C":
        prefix = "Acceptable"
    elif card.grade == "D":
        prefix = "Needs work"
    else:
        prefix = "Poor"

    parts = [f"{prefix} {card.entity_type}"]
    if total_suggestions > 0:
        parts.append(f"with {total_suggestions} suggestions for improvement")

    # Highlight weakest dimension
    if card.dimensions:
        weakest = min(card.dimensions, key=lambda d: d.score)
        if weakest.score < 0.5:
            parts.append(f"(weakest: {weakest.name})")

    return " ".join(parts)
