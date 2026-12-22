"""Run python -m tests.test_docs to regenerate the offline examples."""

import re
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory

from skill_audit.analyzer import analyze_directory, analyze_file
from skill_audit.formatters import format_html, format_toon
from skill_audit.models import ScanSummary
from tests.test_packages import package

EXAMPLES = Path("examples")


def offline_reports() -> dict[str, str]:
    reports = {}
    for name in ("clean-skill", "malicious-skill", "evil-deploy"):
        path = EXAMPLES / f"{name}.md"
        card = analyze_file(path, trust_inline=False)
        card.relative_path = path.name
        scan = ScanSummary.collect([card], scope="file")
        if name != "evil-deploy":
            reports[f"audit-{name}.toon"] = format_toon([card], scan=scan)
        if name != "clean-skill":
            reports[f"audit-{name}.html"] = format_html(
                [card],
                audit_source=str(path),
                audit_command=f"ai-skill-audit audit {path} --mode install --output html",
                scan=scan,
            )

    with TemporaryDirectory() as directory, chdir(directory):
        root = Path("skill")
        package(root, "@tsconfig/strictest")
        cards, skipped = analyze_directory(root, trust_inline=False, security_only=True)
        scan = ScanSummary.collect(cards, skipped)
        assert scan.coverage == "complete" and scan.recommendation == "human_review"
        assert scan.analyzed == 3
        reports["audit-package.html"] = format_html(
            cards,
            audit_source="Inert LeaderboardCoup fixture from tests/test_packages.py",
            audit_command="ai-skill-audit audit ./skill --mode install --security-only --output html",
            scan=scan,
        )
        assert directory not in reports["audit-package.html"]
    return reports


def test_offline_reports_match_scanner():
    for name, content in offline_reports().items():
        assert (EXAMPLES / name).read_text() == content + "\n", f"Refresh {name} with python -m tests.test_docs"


def test_site_links_and_install_guidance():
    site = (EXAMPLES / "index.html").read_text()
    for href in re.findall(r'href="([^"]+)"', site):
        if not href.startswith(("https://", "#")):
            assert (EXAMPLES / href).is_file(), href
    for page in (site, Path("README.md").read_text(), Path("AGENT_USAGE.md").read_text()):
        for option in ("--mode install", "--fail-on human_review", "--output report"):
            assert option in page


if __name__ == "__main__":
    for filename, report in offline_reports().items():
        (EXAMPLES / filename).write_text(report + "\n")
