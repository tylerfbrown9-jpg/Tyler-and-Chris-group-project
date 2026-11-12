"""Command-line entry point: `python -m webprobe scan -u URL ...`"""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime

from webprobe.analyzer import diff_scans
from webprobe.config import ScanConfig
from webprobe.engine import ScanEngine
from webprobe.modules import REGISTRY
from webprobe.report.builder import write_html_report, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webprobe",
        description="Modular web vulnerability scanner for authorized lab targets only.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="crawl a target and run test modules")
    scan.add_argument("-u", "--target", required=True, help="starting URL, e.g. http://localhost:8080/")
    scan.add_argument("-m", "--modules", default="all",
                       help=f"comma-separated module list, or 'all'. Available: {sorted(REGISTRY)}")
    scan.add_argument("-c", "--config", help="path to a YAML config file (overrides defaults)")
    scan.add_argument("-o", "--out", default="reports", help="output directory for reports (default: reports)")
    scan.add_argument("--depth", type=int, default=3, help="max crawl depth (default: 3)")
    scan.add_argument("--max-pages", type=int, default=200, help="max pages to crawl (default: 200)")
    scan.add_argument("--rate", type=float, default=5.0, help="max requests per second (default: 5)")
    scan.add_argument("--allow-host", action="append", default=[],
                       help="additional host to allow (repeatable). Default scope is localhost/127.0.0.1 only.")
    # REVIEW-NOTE [fix 3]: added the --exclude option.
    scan.add_argument("--exclude", action="append", default=[],
                       help="extra URL regex to never visit or submit (repeatable). "
                            "Logout links are always excluded.")
    scan.add_argument("--ai", action="store_true", help="run optional AI triage on findings (needs ANTHROPIC_API_KEY)")
    scan.add_argument("--render-js", action="store_true",
                       help="crawl with a headless browser instead of raw HTML - needed for JS-heavy/SPA targets "
                            "(requires: pip install playwright && playwright install chromium)")
    scan.add_argument("--diff", help="path to a previous scan's JSON report, to show what's new/fixed")
    scan.add_argument("-v", "--verbose", action="store_true", help="debug logging")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.command == "scan":
        return _run_scan(args)
    return 1


def _run_scan(args) -> int:
    if args.config:
        config = ScanConfig.from_file(args.config, target_override=args.target)
    else:
        config = ScanConfig(target=args.target)

    if args.allow_host:
        config.allowed_hosts = list(set(config.allowed_hosts) | set(args.allow_host))
    # REVIEW-NOTE [fix 3]: added - feeds --exclude into the config.
    if args.exclude:
        config.exclude = list(config.exclude) + args.exclude
    config.modules = args.modules.split(",")
    config.depth = args.depth
    config.max_pages = args.max_pages
    config.rate_limit_per_sec = args.rate
    config.output_dir = args.out
    config.ai_triage = args.ai
    config.render_js = args.render_js

    engine = ScanEngine(config)
    try:
        result = engine.run()
    except Exception as exc:
        from webprobe.js_crawler import PlaywrightUnavailable
        if isinstance(exc, PlaywrightUnavailable):
            print(f"\n{exc}")
            return 1
        raise

    if args.ai:
        from webprobe.ai_triage import triage_findings
        triage_findings(result.findings)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = write_json_report(result, config.output_dir, f"scan_{timestamp}.json")
    html_path = write_html_report(result, config.output_dir, f"scan_{timestamp}.html")

    print(f"\nScan complete: {len(result.findings)} findings across {len(result.pages)} pages "
          f"({result.requests_made} requests made).")
    print(f"JSON report: {json_path}")
    print(f"HTML report: {html_path}")

    if args.diff:
        diff = diff_scans(args.diff, result.findings)
        print(f"Diff vs {args.diff}: {diff.summary()}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
