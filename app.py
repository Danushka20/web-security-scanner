from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

from scanner.crawler import crawl
from scanner.headers import check_security_headers
from scanner.models import Finding, ScanReport
from scanner.report_generator import ReportGenerator
from scanner.sqli import detect_sqli
from scanner.xss import detect_xss


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _normalize_target(raw_target: str) -> str:
    target = raw_target.strip()
    if "://" not in target:
        target = f"http://{target}"

    parsed = urlparse(target)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("Target must be a valid URL such as http://127.0.0.1:8000")
    return target


def _dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str, str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (
            finding.category,
            finding.url,
            finding.parameter,
            finding.method,
            finding.title,
            finding.evidence,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda item: (
            SEVERITY_ORDER.get(item.severity.lower(), 99),
            item.category,
            item.url,
            item.parameter,
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Safe educational web security scanner for apps you own or have permission to test."
    )
    parser.add_argument("target", help="Base URL to scan, for example http://127.0.0.1:8000")
    parser.add_argument("--max-depth", type=int, default=2, help="Maximum crawl depth from the seed URL.")
    parser.add_argument("--max-pages", type=int, default=25, help="Maximum number of pages to crawl.")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP timeout in seconds.")
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Directory where JSON and HTML reports will be written.",
    )
    parser.add_argument(
        "--include-post-forms",
        action="store_true",
        help="Probe POST forms as well as GET forms. Use only on apps you are authorized to test.",
    )
    return parser


def run_scan(args: argparse.Namespace) -> ScanReport:
    target = _normalize_target(args.target)
    started_at = datetime.now(timezone.utc)

    pages = crawl(
        target,
        max_depth=max(0, args.max_depth),
        max_pages=max(1, args.max_pages),
        timeout=max(1, args.timeout),
    )

    findings: list[Finding] = []
    notes: list[str] = []

    if not pages:
        notes.append("The crawler did not return any pages. Check the target URL and network reachability.")

    for page in pages:
        findings.extend(check_security_headers(page))
        findings.extend(
            detect_xss(
                page,
                timeout=max(1, args.timeout),
                include_post_forms=bool(args.include_post_forms),
            )
        )
        findings.extend(
            detect_sqli(
                page,
                timeout=max(1, args.timeout),
                include_post_forms=bool(args.include_post_forms),
            )
        )

    if not args.include_post_forms:
        notes.append("POST forms were skipped. Re-run with --include-post-forms only on systems you control.")

    finished_at = datetime.now(timezone.utc)
    unique_findings = _sort_findings(_dedupe_findings(findings))

    return ScanReport(
        target=target,
        started_at=started_at,
        finished_at=finished_at,
        pages=pages,
        findings=unique_findings,
        notes=notes,
    )


def print_summary(report: ScanReport, output_paths: dict[str, Path]) -> None:
    severity_counts = Counter(finding.severity.lower() for finding in report.findings)
    total_duration = report.duration_seconds
    print(f"Target: {report.target}")
    print(f"Pages crawled: {len(report.pages)}")
    print(f"Findings: {len(report.findings)}")
    print(
        "Severity breakdown: "
        + ", ".join(
            f"{level}={severity_counts.get(level, 0)}"
            for level in ("critical", "high", "medium", "low", "info")
        )
    )
    print(f"Duration: {total_duration:.2f}s")
    print(f"JSON report: {output_paths['json']}")
    print(f"HTML report: {output_paths['html']}")


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        report = run_scan(args)
    except ValueError as exc:
        parser.error(str(exc))
        return 2

    output_dir = Path(args.output_dir)
    generator = ReportGenerator(output_dir)
    output_paths = generator.write(report)
    print_summary(report, output_paths)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
