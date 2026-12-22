"""Output formatters for skill-audit results."""

import html as html_mod
import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .models import ScanSummary, ScoreCard


def format_table(card: ScoreCard, verbose: bool = False) -> None:
    """Print a scorecard as a Rich table."""
    console = Console()

    grade_color = _grade_color(card.grade)
    # The letter grade is a QUALITY grade; trust is the verdict's recommendation.
    # Keep the two axes distinct so a low grade can't be misread as "malicious".
    title = f"[bold]{card.entity_name}[/bold] ({card.entity_type}) — {card.score_label}: [{grade_color}]{card.grade}[/{grade_color}] ({card.overall_score:.0%})"
    subtitle = card.relative_path or f"Format: {card.format}"
    if card.verdict:
        subtitle += f"  ·  Trust: {card.verdict.recommendation}"

    console.print()
    console.print(Panel(title, subtitle=subtitle))

    table = Table(show_header=True)
    table.add_column("Dimension", style="bold")
    table.add_column("Score", justify="right")
    table.add_column("Weight", justify="right", style="dim")
    table.add_column("Status")

    for dim in card.dimensions:
        score_color = _grade_color(_score_to_quick_grade(dim.score))
        status = _score_bar(dim.score)
        table.add_row(
            dim.name,
            f"[{score_color}]{dim.score:.0%}[/{score_color}]",
            f"{dim.weight:.0%}",
            status,
        )

    console.print(table)

    if card.verdict:
        console.print()
        mismatch = " [yellow]intent-mismatch[/yellow]" if card.verdict.intent_mismatch else ""
        console.print(f"  [bold]Verdict:[/bold] {card.verdict.recommendation} "
                      f"[dim](profile: {card.verdict.profile}, "
                      f"malice: {card.verdict.malice_indicators}, "
                      f"capability: {card.verdict.capability_risk})[/dim]{mismatch}")
        for reason in card.verdict.reasons[:3]:
            console.print(f"    [dim]- {reason}[/dim]")

    if verbose:
        # In verbose mode, show suggestions (what to fix) prominently,
        # and details (what's good) only for imperfect dimensions
        has_suggestions = any(dim.suggestions for dim in card.dimensions)
        has_imperfect = any(dim.score < 1.0 for dim in card.dimensions)

        if has_suggestions or has_imperfect:
            console.print()
            for dim in card.dimensions:
                # Skip perfect dimensions in verbose — no news is good news
                if dim.score >= 1.0 and not dim.suggestions:
                    continue

                console.print(f"  [bold]{dim.name}[/bold] ({dim.score:.0%})")

                # Show details for imperfect or interesting dimensions
                for detail in dim.details:
                    console.print(f"    [green]+[/green] {detail}")
                for suggestion in dim.suggestions:
                    console.print(f"    [yellow]![/yellow] {suggestion}")

    if card.entity_type == "mcp-config":
        _format_mcp_summary(card, console)
    elif card.summary:
        console.print(f"\n  {card.summary}")

    console.print()


def _format_mcp_summary(card: ScoreCard, console: Console) -> None:
    """Print enhanced summary for MCP config scorecards."""
    # Extract risk level from summary (e.g. "risk: CRITICAL")
    import re
    risk_match = re.search(r"risk:\s*(\w+)", card.summary)
    risk = risk_match.group(1) if risk_match else "UNKNOWN"

    risk_colors = {"CRITICAL": "red bold", "HIGH": "red", "MEDIUM": "yellow", "LOW": "green"}
    risk_color = risk_colors.get(risk, "white")

    # Find weakest dimension
    weakest = min(card.dimensions, key=lambda d: d.score) if card.dimensions else None
    weakest_detail = ""
    if weakest and weakest.score < 1.0:
        finding_count = len(weakest.suggestions)
        weakest_detail = f" — Weakest: {weakest.name}"
        if finding_count:
            weakest_detail += f" ({finding_count} finding{'s' if finding_count != 1 else ''})"

    # Count servers from summary
    server_match = re.search(r"(\d+) server", card.summary)
    servers = server_match.group(1) if server_match else "?"
    total_findings = sum(len(d.suggestions) for d in card.dimensions)

    console.print(f"\n  [bold]Overall Risk: [{risk_color}]{risk}[/{risk_color}][/bold]{weakest_detail}")
    console.print(f"  [dim]{servers} server(s) configured, {total_findings} finding(s)[/dim]")

    # Show recommendation for anything below A
    if card.grade not in ("A",):
        has_secrets = any(d.name == "secret_hygiene" and d.score < 1.0 for d in card.dimensions)
        has_access = any(d.name in ("command_safety", "filesystem_scope") and d.score < 1.0 for d in card.dimensions)

        rec_parts = []
        if has_secrets:
            rec_parts.append("move all secrets to a .env file or credential manager")
        if has_access:
            rec_parts.append("apply least-privilege rules for filesystem and shell access")
        if not rec_parts:
            rec_parts.append("review findings and address flagged issues")

        console.print(f"\n  [yellow bold]Recommendation:[/yellow bold] {'; '.join(rec_parts).capitalize()}.")


def format_llm_findings(findings: list, entity_name: str, model: str,
                        verbose: bool = False, error: str = "") -> None:
    """Print LLM review findings grouped by severity with deduplication."""
    console = Console()

    if error:
        console.print(f"    [red]Error: {error}[/red]")
        return

    if not findings:
        console.print(f"    [green]No flags raised by the LLM review[/green] [dim]({model})[/dim]")
        return

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    ordered = sorted(findings, key=lambda f: severity_order.get(f.severity, 4))

    severity_labels = {
        "critical": "[red bold]CRITICAL[/red bold]",
        "high": "[red]HIGH[/red]",
        "medium": "[yellow]MEDIUM[/yellow]",
        "low": "[dim]LOW[/dim]",
    }

    # Top Risks summary — show critical+high as a quick glance box
    top_risks = [f for f in ordered if f.severity in ("critical", "high")]
    if top_risks:
        console.print("    [bold]Top Risks[/bold]")
        for f in top_risks:
            label = severity_labels[f.severity]
            console.print(f"      {label}  {f.message}")
        console.print()

    # Group findings by severity
    groups: dict[str, list] = {}
    for f in ordered:
        groups.setdefault(f.severity, []).append(f)

    # Print each severity group with details (skip critical/high if already shown above without verbose)
    for severity in ("critical", "high", "medium", "low"):
        group = groups.get(severity, [])
        if not group:
            continue

        # In non-verbose mode, critical/high details already shown in Top Risks
        if severity in ("critical", "high") and not verbose:
            # Just show the fixes inline under Top Risks
            for finding in group:
                if finding.recommendation:
                    console.print(f"      [green]Fix:[/green] {finding.recommendation}")
            if group:
                console.print()
            continue

        label = severity_labels[severity]
        header = {
            "critical": "Immediate action recommended",
            "high": "Should be addressed",
            "medium": "Worth reviewing",
            "low": "Minor concerns",
        }[severity]
        console.print(f"    {label} — {header}")

        for finding in group:
            console.print(f"      - {finding.message}")
            if finding.recommendation:
                console.print(f"        [green]Fix:[/green] {finding.recommendation}")
            if verbose and finding.evidence:
                evidence = finding.evidence.replace("\n", " ").strip()[:150]
                console.print(f"        [dim]Evidence: {evidence}[/dim]")

        console.print()

    console.print(f"    [dim]{len(findings)} finding(s) via {model}[/dim]")


def format_json(cards: list[ScoreCard], *, audit_payload: bool = False,
                scan: ScanSummary | None = None, envelope: bool = False) -> str:
    """Keep the array interface and offer a report envelope for empty scans."""
    rows = [c.to_audit_payload() if audit_payload else c.to_dict() for c in cards]
    if scan:
        for card, row in zip(cards, rows, strict=True):
            row["relative_path"] = card.review_key
            if not envelope:
                row["scan"] = scan.model_dump()
        if envelope:
            return json.dumps({"scan": scan.model_dump(), "files": rows}, indent=2)
    return json.dumps(rows, indent=2)


_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def format_sarif(
    cards: list[ScoreCard],
    llm_findings: dict[str, list] | None = None,
    scan: ScanSummary | None = None,
) -> str:
    """Format scorecards as SARIF v2.1.0 for CI / GitHub Code Scanning."""
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    def _register_rule(rule_id: str, category: str, severity: str, description: str) -> None:
        if rule_id in rules_by_id:
            return
        rules_by_id[rule_id] = {
            "id": rule_id,
            "name": category,
            "shortDescription": {"text": description},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(severity, "warning")},
            "properties": {"category": category, "severity": severity},
        }

    for card in cards:
        artifact_uri = str(card.file_path) if card.file_path else card.entity_name
        rec = card.verdict.recommendation if card.verdict else None

        for dim in card.dimensions:
            for finding in dim.findings:
                if finding.disposition != "active":
                    continue
                _register_rule(
                    finding.id,
                    finding.category,
                    finding.severity,
                    f"{finding.category}: {finding.message}",
                )
                msg = finding.message
                if finding.evidence:
                    msg = f"{msg} (evidence: {finding.evidence})"
                props: dict = {
                    "category": finding.category,
                    "severity": finding.severity,
                    "transparency": finding.transparency,
                    "confidence": finding.confidence,
                    "source": finding.source,
                    "entity_name": card.entity_name,
                }
                if rec:
                    props["recommendation"] = rec
                results.append({
                    "ruleId": finding.id,
                    "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                            }
                        }
                    ],
                    "properties": props,
                })

        if llm_findings and card.review_key in llm_findings:
            for lf in llm_findings[card.review_key]:
                sev = getattr(lf, "severity", "medium")
                cat = getattr(lf, "category", "LLM_REVIEW")
                rule_id = f"LLM_{cat}"
                _register_rule(rule_id, cat, sev, f"LLM {cat} review finding")
                msg = getattr(lf, "message", "")
                evidence = getattr(lf, "evidence", "")
                if evidence:
                    msg = f"{msg} (evidence: {evidence})"
                results.append({
                    "ruleId": rule_id,
                    "level": _SARIF_LEVEL.get(sev, "warning"),
                    "message": {"text": msg},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                            }
                        }
                    ],
                    "properties": {
                        "category": cat,
                        "severity": sev,
                        "source": "llm",
                        "entity_name": card.entity_name,
                    },
                })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skill-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/dawalama/skill-audit",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                **({"properties": {"scan": scan.model_dump()}} if scan else {}),
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_toon(cards: list[ScoreCard], scan: ScanSummary | None = None) -> str:
    """Format scorecards as compact TOON for agent context."""
    payload = {
        **({"scan": scan.model_dump()} if scan else {}),
        "audits": [_card_to_agent_dict(card) for card in cards],
    }
    return _to_toon(payload)


def _card_to_agent_dict(card: ScoreCard) -> dict:
    """Return the agent-oriented subset of a scorecard."""
    findings = []
    for dim in card.dimensions:
        for finding in dim.findings:
            findings.append({
                "id": finding.id,
                "category": finding.category,
                "severity": finding.severity,
                "source": finding.source,
                "confidence": round(finding.confidence, 2),
                "disposition": finding.disposition,
                "message": finding.message,
                "evidence": finding.evidence,
            })

    verdict = card.verdict.model_dump() if card.verdict else _risk_summary(card, findings)
    dimensions = [
        {
            "name": dim.name,
            "score": round(dim.score, 3),
            "weight": round(dim.weight, 3),
            "findings": len(dim.findings),
        }
        for dim in card.dimensions
    ]

    return {
        "entity_type": card.entity_type,
        "entity_name": card.entity_name,
        "format": card.format,
        "grade": card.grade,
        "overall_score": round(card.overall_score, 3),
        "file_path": card.relative_path or (card.file_path.name if card.file_path else None),
        "summary": card.summary,
        "verdict": verdict,
        "dimensions": dimensions,
        "findings": findings,
    }


def _risk_summary(card: ScoreCard, findings: list[dict]) -> dict:
    """Summarize active findings into an agent decision hint."""
    active = [f for f in findings if f["disposition"] == "active"]
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in active:
        severity = finding["severity"]
        if severity in counts:
            counts[severity] += 1
    max_severity = "none"
    for severity, _ in sorted(severity_order.items(), key=lambda item: item[1], reverse=True):
        if counts[severity]:
            max_severity = severity
            break

    if counts["critical"]:
        action = "block"
    elif counts["high"]:
        action = "human_review"
    elif counts["medium"] or counts["low"]:
        action = "warn"
    else:
        action = "allow"

    return {
        "active_findings": len(active),
        "critical": counts["critical"],
        "high": counts["high"],
        "medium": counts["medium"],
        "low": counts["low"],
        "max_severity": max_severity,
        "recommended_action": action,
    }


def _to_toon(value, indent: int = 0, key: str | None = None) -> str:
    """Encode JSON-like data as a conservative TOON subset."""
    prefix = " " * indent
    if isinstance(value, dict):
        lines = []
        if key is not None:
            lines.append(f"{prefix}{_toon_key(key)}:")
            child_indent = indent + 2
        else:
            child_indent = indent
        for child_key, child_value in value.items():
            encoded = _to_toon(child_value, child_indent, child_key)
            if encoded:
                lines.append(encoded)
        return "\n".join(lines)

    if isinstance(value, list):
        header = f"{prefix}{_toon_key(key)}[{len(value)}]:" if key is not None else f"{prefix}[{len(value)}]:"
        if not value:
            return f"{prefix}{_toon_key(key)}: []" if key is not None else f"{prefix}[]"
        if _is_tabular(value):
            keys = list(value[0].keys())
            delimiter = "\t"
            fields = delimiter.join(_toon_key(k) for k in keys)
            rows = [
                " " * (indent + 2) + delimiter.join(_toon_scalar(item[k], delimiter=delimiter) for k in keys)
                for item in value
            ]
            tab_header = f"{prefix}{_toon_key(key)}[{len(value)}\t]{{{fields}}}:" if key is not None else f"{prefix}[{len(value)}\t]{{{fields}}}:"
            return "\n".join([tab_header, *rows])
        lines = [header]
        for item in value:
            item_prefix = " " * (indent + 2)
            if isinstance(item, dict):
                item_lines = _to_toon(item, indent + 4).splitlines()
                if item_lines:
                    lines.append(f"{item_prefix}- {item_lines[0].lstrip()}")
                    lines.extend(item_lines[1:])
                else:
                    lines.append(f"{item_prefix}-")
            else:
                lines.append(f"{item_prefix}- {_toon_scalar(item)}")
        return "\n".join(lines)

    if key is None:
        return f"{prefix}{_toon_scalar(value)}"
    return f"{prefix}{_toon_key(key)}: {_toon_scalar(value)}"


def _is_tabular(value: list) -> bool:
    """Return True if a list can be encoded as a TOON tabular array."""
    if not value or not all(isinstance(item, dict) for item in value):
        return False
    keys = list(value[0].keys())
    if not keys:
        return False
    for item in value:
        if list(item.keys()) != keys:
            return False
        if any(isinstance(v, dict | list) for v in item.values()):
            return False
    return True


def _toon_key(value: str) -> str:
    """Encode an object key."""
    if value.replace("_", "").replace("-", "").isalnum() and value[:1].isalpha():
        return value
    return json.dumps(value)


def _toon_scalar(value, delimiter: str = ",") -> str:
    """Encode a primitive scalar for TOON."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    text = str(value)
    needs_quotes = (
        text == ""
        or text != text.strip()
        or text in {"true", "false", "null", "-"}
        or text.startswith("-")
        or any(ch in text for ch in (":", '"', "\\", "[", "]", "{", "}", "\n", "\r", "\t", delimiter))
    )
    if not needs_quotes:
        try:
            float(text)
            needs_quotes = True
        except ValueError:
            pass
    return json.dumps(text) if needs_quotes else text


def format_markdown(card: ScoreCard) -> str:
    """Format a scorecard as markdown."""
    lines = [
        f"# {card.entity_name} ({card.entity_type})",
        "",
        f"**{card.score_label} grade:** {card.grade} ({card.overall_score:.0%})  ",
    ]
    if card.verdict:
        lines.append(
            f"**Trust verdict:** {card.verdict.recommendation} "
            f"(malice: {card.verdict.malice_indicators}, "
            f"capability: {card.verdict.capability_risk})  "
        )
    lines += [
        f"**Format:** {card.format}  ",
        *([f"**File:** `{card.relative_path}`"] if card.relative_path else []),
        "",
        "## Dimensions",
        "",
        "| Dimension | Score | Weight |",
        "|-----------|-------|--------|",
    ]

    for dim in card.dimensions:
        lines.append(f"| {dim.name} | {dim.score:.0%} | {dim.weight:.0%} |")

    lines.append("")

    for dim in card.dimensions:
        if dim.suggestions:
            lines.append(f"### {dim.name}")
            lines.append("")
            for detail in dim.details:
                lines.append(f"- {detail}")
            for suggestion in dim.suggestions:
                lines.append(f"- **Fix:** {suggestion}")
            lines.append("")

    if card.summary:
        lines.append(f"**Summary:** {card.summary}")

    return "\n".join(lines)


def format_summary_table(cards: list[ScoreCard]) -> None:
    """Print a summary table of multiple scorecards."""
    console = Console()

    table = Table(title="Skill Audit Summary", show_header=True)
    table.add_column("File", style="bold")
    table.add_column("Type")
    table.add_column("Name")
    table.add_column("Grade", justify="center")
    table.add_column("Score", justify="right")
    table.add_column("Issues", justify="right")
    table.add_column("Trust")

    for card in sorted(cards, key=lambda c: c.overall_score, reverse=True):
        grade_color = _grade_color(card.grade)
        suggestions = sum(len(d.suggestions) for d in card.dimensions)
        file_name = card.relative_path or (card.file_path.name if card.file_path else "?")
        table.add_row(
            file_name,
            card.entity_type,
            card.entity_name,
            f"[{grade_color}]{card.grade}[/{grade_color}]",
            f"{card.overall_score:.0%}",
            str(suggestions) if suggestions else "-",
            card.verdict.recommendation if card.verdict else "-",
        )

    console.print()
    console.print(table)

    if cards:
        avg = sum(c.overall_score for c in cards) / len(cards)
        console.print(f"\n  {len(cards)} results, average score: {avg:.0%}")
    console.print()


def _trust_label(card: ScoreCard) -> str:
    """A compact ' · Trust: <recommendation>' tag — the trust axis, distinct from
    the quality grade."""
    if not card.verdict:
        return ""
    return f"  ·  Trust: {card.verdict.recommendation}"


def _trust_badge(card: ScoreCard) -> str:
    """A prominent trust pill for the report header so the safety decision reads
    independently of the quality grade."""
    if not card.verdict:
        return ""
    rec = card.verdict.recommendation
    return (
        f'<span class="trust-badge" style="background:{_rec_color(rec)}" '
        f'title="Trust verdict">{_rec_label(rec)}</span>'
    )


def format_html(cards: list[ScoreCard], llm_findings: dict[str, list] | None = None, audit_source: str = "", audit_command: str = "", scan: ScanSummary | None = None) -> str:
    """Generate a self-contained HTML report for scorecards.

    Args:
        cards: ScoreCards to render
        llm_findings: Optional dict mapping entity_name -> list of LLMFinding objects
        audit_source: The path/URL that was audited
        audit_command: The full CLI command used
    """
    grade_colors = {
        "A": "#22c55e",
        "B": "#3b82f6",
        "C": "#eab308",
        "D": "#ef4444",
        "F": "#dc2626",
    }

    def _score_color_css(score: float) -> str:
        if score >= 0.8:
            return grade_colors["A"]
        elif score >= 0.6:
            return grade_colors["B"]
        elif score >= 0.4:
            return grade_colors["C"]
        else:
            return grade_colors["D"]

    def _esc(text: str) -> str:
        return html_mod.escape(text)

    def _slug(name: str) -> str:
        """Convert a name to a URL-safe anchor slug."""
        import re as _re
        return _re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')

    def _render_card(card: ScoreCard) -> str:
        gc = grade_colors.get(card.grade, "#888")
        slug = _slug(card.review_key)
        sections = []

        # Header
        sections.append(f'''<div class="card" id="{slug}">
  <div class="card-header">
    <div class="card-title">
      <h2>{_esc(card.entity_name)}</h2>
      <span class="badge" style="background:{gc}" title="{card.score_label} grade">{_esc(card.grade)}</span>{_trust_badge(card)}
    </div>
    <div class="card-meta">
      <span class="tag">{_esc(card.entity_type)}</span>
      <span class="tag">{_esc(card.format)}</span>
      <span class="score-label">{card.score_label}: {card.overall_score:.0%}{_trust_label(card)}</span>
    </div>
  </div>''')

        # Dimensions
        sections.append('  <div class="dimensions">')
        for dim in card.dimensions:
            sc = _score_color_css(dim.score)
            pct = dim.score * 100
            sections.append(f'''    <div class="dim-row">
      <div class="dim-info">
        <span class="dim-name">{_esc(dim.name)}</span>
        <span class="dim-score" style="color:{sc}">{dim.score:.0%}</span>
        <span class="dim-weight">weight {dim.weight:.0%}</span>
      </div>
      <div class="bar-track">
        <div class="bar-fill" style="width:{pct:.1f}%;background:{sc}"></div>
      </div>
    </div>''')
        sections.append('  </div>')

        # Context-aware verdict
        if card.verdict:
            v = card.verdict
            mismatch_span = (
                '\n    <span>Intent: mismatch</span>' if v.intent_mismatch else ""
            )
            sections.append(f'''  <div class="verdict">
    <strong>Verdict: {_esc(v.recommendation)}</strong>
    <span>Profile: {_esc(v.profile)}</span>
    <span>Malice: {_esc(v.malice_indicators)}</span>
    <span>Capability: {_esc(v.capability_risk)}</span>{mismatch_span}
    <p>{_esc(v.summary)}</p>
  </div>''')

        # Details / suggestions (collapsible)
        has_details = any(dim.details or dim.suggestions for dim in card.dimensions)
        if has_details:
            sections.append('  <details class="detail-section"><summary>Details &amp; Suggestions</summary>')
            for dim in card.dimensions:
                if not dim.details and not dim.suggestions:
                    continue
                sections.append(f'    <h4>{_esc(dim.name)} ({dim.score:.0%})</h4>')
                if dim.details:
                    sections.append('    <ul class="detail-list">')
                    for d in dim.details:
                        sections.append(f'      <li>{_esc(d)}</li>')
                    sections.append('    </ul>')
                if dim.suggestions:
                    sections.append('    <ul class="suggestion-list">')
                    for s in dim.suggestions:
                        sections.append(f'      <li>{_esc(s)}</li>')
                    sections.append('    </ul>')
            sections.append('  </details>')

        # LLM findings
        card_llm = (llm_findings or {}).get(card.review_key, [])
        if card_llm:
            severity_colors = {
                "critical": "#dc2626", "high": "#ef4444",
                "medium": "#ca8a04", "low": "#94a3b8",
            }
            sections.append('  <div class="llm-section">')
            sections.append('    <h3>LLM Security Review</h3>')
            for sev in ("critical", "high", "medium", "low"):
                group = [f for f in card_llm if f.severity == sev]
                if not group:
                    continue
                color = severity_colors.get(sev, "#888")
                label = sev.upper()
                sections.append(f'    <div class="llm-group"><span class="llm-sev" style="color:{color}">{label}</span>')
                sections.append('    <ul>')
                for f in group:
                    sections.append(f'      <li>{_esc(f.message)}')
                    if f.recommendation:
                        sections.append(f'        <br><span class="llm-fix">Fix: {_esc(f.recommendation)}</span>')
                    sections.append('      </li>')
                sections.append('    </ul></div>')
            sections.append('  </div>')

        # Summary
        if card.summary:
            sections.append(f'  <p class="summary">{_esc(card.summary)}</p>')

        sections.append('</div>')
        return "\n".join(sections)

    # Build summary table if multiple cards
    summary_html = ""
    if len(cards) > 1:
        sorted_cards = sorted(cards, key=lambda c: c.overall_score, reverse=True)
        avg = sum(c.overall_score for c in cards) / len(cards)
        rows = []
        for card in sorted_cards:
            gc = grade_colors.get(card.grade, "#888")
            fname = card.relative_path or (card.file_path.name if card.file_path else "?")
            suggestions = sum(len(d.suggestions) for d in card.dimensions)
            issue_str = str(suggestions) if suggestions else "-"
            slug = _slug(card.review_key)
            rows.append(f'''      <tr>
        <td><a href="#{slug}">{_esc(fname)}</a></td>
        <td class="hide-mobile">{_esc(card.entity_type)}</td>
        <td><a href="#{slug}">{_esc(card.entity_name)}</a></td>
        <td style="text-align:center"><span class="badge-sm" style="background:{gc}">{_esc(card.grade)}</span></td>
        <td style="text-align:right">{card.overall_score:.0%}</td>
        <td class="hide-mobile" style="text-align:right">{issue_str}</td>
      </tr>''')
        summary_html = f'''<div class="summary-section">
  <h2>Summary</h2>
  <table class="summary-table">
    <thead>
      <tr><th>File</th><th class="hide-mobile">Type</th><th>Name</th><th>Grade</th><th>Score</th><th class="hide-mobile">Issues</th></tr>
    </thead>
    <tbody>
{"".join(rows)}
    </tbody>
  </table>
  <p class="avg-score">{len(cards)} results &mdash; average score: {avg:.0%}</p>
</div>'''

    card_html = "\n".join(_render_card(c) for c in cards)

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Skill Audit Report</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; }}
  html {{ scroll-behavior: smooth; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: #f8f9fa; color: #1a1a2e; margin: 0; padding: 2rem;
    line-height: 1.5;
  }}
  .container {{ max-width: 860px; margin: 0 auto; }}
  h1 {{ font-size: 1.5rem; margin-bottom: 0.5rem; color: #1a1a2e; }}
  .audit-meta {{
    background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 6px;
    padding: 0.5rem 0.75rem; margin-bottom: 0.5rem; font-size: 0.85rem;
    overflow-x: auto;
  }}
  .audit-meta code {{ background: none; padding: 0; color: #334155; }}
  .audit-source {{ font-size: 0.85rem; color: #64748b; margin-bottom: 1.5rem; }}
  .audit-source code {{ font-size: 0.85rem; }}
  .card {{
    background: #fff; border: 1px solid #e2e8f0; border-radius: 8px;
    padding: 1.5rem; margin-bottom: 1.5rem; box-shadow: 0 1px 3px rgba(0,0,0,0.06);
  }}
  .card-header {{ margin-bottom: 1rem; }}
  .card-title {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.5rem; }}
  .card-title h2 {{ margin: 0; font-size: 1.25rem; }}
  .badge {{
    display: inline-flex; align-items: center; justify-content: center;
    color: #fff; font-weight: 700; font-size: 0.9rem;
    width: 2rem; height: 2rem; border-radius: 6px;
  }}
  .badge-sm {{
    display: inline-flex; align-items: center; justify-content: center;
    color: #fff; font-weight: 700; font-size: 0.75rem;
    width: 1.5rem; height: 1.5rem; border-radius: 4px;
  }}
  .trust-badge {{
    display: inline-flex; align-items: center;
    color: #fff; font-weight: 700; font-size: 0.72rem; letter-spacing: 0.02em;
    padding: 0.3rem 0.7rem; border-radius: 999px; text-transform: uppercase;
  }}
  .card-meta {{ display: flex; align-items: center; gap: 0.5rem; }}
  .tag {{
    background: #f1f5f9; color: #64748b; padding: 0.15rem 0.5rem;
    border-radius: 4px; font-size: 0.8rem;
  }}
  .score-label {{ font-size: 0.85rem; color: #64748b; margin-left: auto; }}
  .dimensions {{ display: flex; flex-direction: column; gap: 0.6rem; }}
  .dim-row {{ }}
  .dim-info {{
    display: flex; align-items: baseline; gap: 0.5rem; margin-bottom: 0.2rem;
  }}
  .dim-name {{ font-weight: 600; font-size: 0.85rem; min-width: 120px; }}
  .dim-score {{ font-weight: 600; font-size: 0.85rem; min-width: 36px; text-align: right; }}
  .dim-weight {{ font-size: 0.75rem; color: #94a3b8; }}
  .bar-track {{
    height: 8px; background: #e2e8f0; border-radius: 4px; overflow: hidden;
  }}
  .bar-fill {{
    height: 100%; border-radius: 4px; transition: width 0.3s ease;
  }}
  .detail-section {{
    margin-top: 1rem; border-top: 1px solid #e2e8f0; padding-top: 0.75rem;
  }}
  .detail-section summary {{
    cursor: pointer; font-weight: 600; font-size: 0.9rem; color: #475569;
  }}
  .detail-section h4 {{ margin: 0.75rem 0 0.25rem; font-size: 0.85rem; color: #334155; }}
  .detail-list {{ margin: 0.25rem 0; padding-left: 1.25rem; }}
  .detail-list li {{ font-size: 0.82rem; color: #16a34a; margin-bottom: 0.15rem; }}
  .suggestion-list {{ margin: 0.25rem 0; padding-left: 1.25rem; }}
  .suggestion-list li {{ font-size: 0.82rem; color: #ca8a04; margin-bottom: 0.15rem; }}
  .summary {{ font-size: 0.85rem; color: #475569; margin-top: 0.75rem; }}
  .verdict {{
    background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px;
    padding: 0.75rem; margin: 1rem 0; font-size: 0.85rem; color: #334155;
  }}
  .verdict strong {{ display: block; margin-bottom: 0.35rem; color: #0f172a; }}
  .verdict span {{
    display: inline-block; margin-right: 0.75rem; color: #475569;
  }}
  .verdict p {{ margin: 0.35rem 0 0; color: #64748b; }}
  .llm-section {{
    margin-top: 1rem; border-top: 1px solid #e2e8f0; padding-top: 0.75rem;
  }}
  .llm-section h3 {{ font-size: 0.95rem; color: #334155; margin-bottom: 0.5rem; }}
  .llm-group {{ margin-bottom: 0.5rem; }}
  .llm-sev {{ font-weight: 700; font-size: 0.8rem; text-transform: uppercase; }}
  .llm-group ul {{ margin: 0.25rem 0 0.5rem; padding-left: 1.25rem; }}
  .llm-group li {{ font-size: 0.82rem; color: #334155; margin-bottom: 0.3rem; }}
  .llm-fix {{ color: #16a34a; font-size: 0.8rem; }}
  .summary-section {{
    background: #fff; border: 1px solid #e2e8f0; border-radius: 8px;
    padding: 1.5rem; margin-bottom: 1.5rem; box-shadow: 0 1px 3px rgba(0,0,0,0.06);
  }}
  .summary-section h2 {{ margin: 0 0 1rem; font-size: 1.1rem; }}
  .summary-table {{
    width: 100%; border-collapse: collapse; font-size: 0.85rem;
  }}
  .summary-table th {{
    text-align: left; padding: 0.5rem 0.75rem; border-bottom: 2px solid #e2e8f0;
    font-weight: 600; color: #475569; font-size: 0.8rem; text-transform: uppercase;
    letter-spacing: 0.03em;
  }}
  .summary-table td {{
    padding: 0.5rem 0.75rem; border-bottom: 1px solid #f1f5f9;
  }}
  .avg-score {{ font-size: 0.85rem; color: #64748b; margin-top: 0.75rem; }}
  .summary-table a {{ color: #2563eb; text-decoration: none; }}
  .summary-table a:hover {{ text-decoration: underline; }}
  footer {{
    text-align: center; color: #94a3b8; font-size: 0.75rem;
    margin-top: 2rem; padding-top: 1rem; border-top: 1px solid #e2e8f0;
  }}
  /* Mobile responsive */
  @media (max-width: 640px) {{
    body {{ padding: 0.75rem; }}
    .hide-mobile {{ display: none; }}
    h1 {{ font-size: 1.2rem; }}
    .card {{ padding: 1rem; }}
    .card-title {{ flex-wrap: wrap; gap: 0.5rem; }}
    .card-title h2 {{ font-size: 1.05rem; }}
    .card-meta {{ flex-wrap: wrap; gap: 0.4rem; }}
    .score-label {{ margin-left: 0; }}
    .dim-info {{ flex-wrap: wrap; gap: 0.25rem; }}
    .dim-name {{ min-width: auto; font-size: 0.8rem; }}
    .dim-score {{ min-width: auto; font-size: 0.8rem; }}
    .dim-weight {{ font-size: 0.7rem; }}
    .bar-track {{ height: 6px; }}
    .audit-meta {{ font-size: 0.75rem; word-break: break-all; }}
    .audit-source {{ font-size: 0.75rem; }}
    .summary-section {{ padding: 1rem; overflow-x: auto; }}
    .summary-table {{ font-size: 0.75rem; }}
    .summary-table th, .summary-table td {{ padding: 0.35rem 0.4rem; }}
    .detail-list li, .suggestion-list li {{ font-size: 0.78rem; }}
    .llm-group li {{ font-size: 0.78rem; }}
    .llm-fix {{ font-size: 0.75rem; }}
  }}
  .nav {{ display: flex; align-items: center; gap: 1.5rem; margin-bottom: 1.5rem; padding-bottom: 1rem; border-bottom: 1px solid #e2e8f0; font-size: 0.85rem; }}
  .nav a {{ color: #2563eb; text-decoration: none; }}
  .nav a:hover {{ text-decoration: underline; }}
  .nav .sep {{ color: #cbd5e1; }}
  @media print {{
    body {{ background: #fff; padding: 0.5rem; }}
    .card {{ box-shadow: none; break-inside: avoid; }}
    .detail-section {{ open: true; }}
    details[open] summary {{ display: none; }}
    .nav {{ display: none; }}
  }}
</style>
</head>
<body>
<div class="container">
  <nav class="nav">
    <a href="https://dawalama.github.io/skill-audit/">All Reports</a>
    <span class="sep">|</span>
    <a href="https://github.com/dawalama/skill-audit">GitHub</a>
    <span class="sep">|</span>
    <a href="https://pypi.org/project/ai-skill-audit/">PyPI</a>
  </nav>
  <h1>Skill Audit Report</h1>
{f'  <div class="audit-meta"><code>{_esc(audit_command)}</code></div>' if audit_command else ''}
{f'  <p class="audit-source">Source: <code>{_esc(audit_source)}</code></p>' if audit_source else ''}
{f'<p><strong>{_esc(scan.describe())}</strong></p>' if scan else ''}
{summary_html}
{card_html}
  <footer>Generated by ai-skill-audit v{__version__}</footer>
</div>
</body>
</html>'''


def _grade_color(grade: str) -> str:
    return {
        "A": "green",
        "B": "blue",
        "C": "yellow",
        "D": "red",
        "F": "red bold",
    }.get(grade, "white")


# Trust verdict → colour + short label. The trust recommendation is the safety
# decision and must read independently of the quality grade (a well-written
# malicious skill is a quality C but a trust BLOCK).
_REC_COLOR = {
    "block": "#b62324",
    "human_review": "#9e6a03",
    "warn": "#9e6a03",
    "allow": "#238636",
}
_REC_LABEL = {
    "block": "⛔ Block",
    "human_review": "⚠ Review",
    "warn": "Warn",
    "allow": "✓ Allow",
}


def _rec_color(recommendation: str) -> str:
    return _REC_COLOR.get(recommendation, "#64748b")


def _rec_label(recommendation: str) -> str:
    return _REC_LABEL.get(recommendation, recommendation)


def _score_bar(score: float, width: int = 10) -> str:
    filled = int(score * width)
    empty = width - filled
    return f"[green]{'█' * filled}[/green][dim]{'░' * empty}[/dim]"


def _score_to_quick_grade(score: float) -> str:
    if score >= 0.8:
        return "A"
    elif score >= 0.6:
        return "B"
    elif score >= 0.4:
        return "C"
    else:
        return "D"
