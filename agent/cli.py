"""Command-line entrypoint for the WP Plugin Security Analysis Agent.

Usage:
    wp-sec-agent scan <path-to-plugin.zip | plugin-folder> [options]

This increment implements the ingest -> metadata -> classify -> semgrep ->
normalize flow and prints a JSON scan summary. Report generation and LLM review
are wired in later.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from agent import __version__
from agent.config import REPO_ROOT, Config
from agent.pipeline import ScanPipeline, ScanResult
from agent.reports.html import generate_html
from agent.reports.markdown import generate_markdown

# Sentinel for `--report`/`--html` used without a path (write to default location).
_REPORT_DEFAULT = "__default__"


def _load_dotenv() -> None:
    """Load ``KEY=VALUE`` pairs from a project-root ``.env`` into the environment.

    Zero-dependency and non-destructive: existing environment variables win, so
    an exported key overrides the file. Lets ``--llm`` pick up an API key from
    ``.env`` without ever passing the secret on the command line.
    """
    env_path = REPO_ROOT / ".env"
    if not env_path.exists():
        return
    try:
        lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def _cmd_scan(args: argparse.Namespace) -> int:
    source = Path(args.path).expanduser()
    if not source.exists():
        print(f"error: input path not found: {source}", file=sys.stderr)
        return 2

    config = Config.load(
        default_path=Path(args.config) if args.config else None,
    )
    if getattr(args, "llm", False) or getattr(args, "rag", False):
        config.default.setdefault("llm", {})["enabled"] = True
    if getattr(args, "llm_provider", None):
        config.default.setdefault("llm", {})["provider"] = args.llm_provider
    if getattr(args, "rag", False):
        config.default.setdefault("rag", {})["enabled"] = True
    pipeline = ScanPipeline(config=config)

    try:
        result = pipeline.run_scan(source, scan_id=args.scan_id)
    except Exception as exc:  # noqa: BLE001 - top-level CLI guard
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return 1

    if getattr(args, "report", None):
        _write_report(result, config, args.report)

    if getattr(args, "html", None):
        _write_html(result, config, args.html)

    if getattr(args, "save", False) or config.get("storage.enabled", False):
        _save_scan(result, config)

    _emit(result, args)
    # Non-zero exit if any HIGH/CRITICAL finding, for CI usage.
    if any(f.severity.rank >= 3 for f in result.findings):
        return 3
    return 0


def _db(config: Config):
    from agent.storage.db import FindingDB

    return FindingDB(config.resolve_path(config.get("storage.db_path", ".wp-sec-findings.sqlite")))


def _save_scan(result: ScanResult, config: Config) -> None:
    with _db(config) as db:
        db.save_scan(result)
        print(f"saved scan '{result.scan_id}' ({len(result.findings)} findings) to the Finding DB")


def _cmd_history(args: argparse.Namespace) -> int:
    config = Config.load(default_path=Path(args.config) if args.config else None)
    with _db(config) as db:
        scans = db.list_scans()
    if not scans:
        print("No scans stored yet. Run a scan with --save.")
        return 0
    print(f"{'SCAN ID':<24} {'PLUGIN':<28} {'VER':<10} {'FINDINGS':>8}  CREATED")
    for s in scans:
        print(
            f"{s.scan_id:<24} {s.plugin_name[:27]:<28} {s.plugin_version[:9]:<10} "
            f"{s.num_findings:>8}  {s.created_at[:19]}"
        )
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    config = Config.load(default_path=Path(args.config) if args.config else None)
    with _db(config) as db:
        for sid in (args.old, args.new):
            if not db.scan_exists(sid):
                print(f"error: scan '{sid}' not found in the Finding DB", file=sys.stderr)
                return 2
        diff = db.diff(args.old, args.new)

    print(f"Diff {args.old} -> {args.new}")
    print(f"  new:       {len(diff.new)}")
    print(f"  fixed:     {len(diff.fixed)}")
    print(f"  moved:     {len(diff.moved)}  (same issue, shifted line)")
    print(f"  unchanged: {len(diff.unchanged)}")
    if diff.new:
        print("\n-- NEW findings --")
        for f in sorted(diff.new, key=lambda x: -x.severity.rank):
            print(f"  + [{f.severity.value}] {f.category.value} {f.location.file}:{f.location.line} ({f.rule_id})")
    if diff.fixed:
        print("\n-- FIXED findings --")
        for f in sorted(diff.fixed, key=lambda x: -x.severity.rank):
            print(f"  - [{f.severity.value}] {f.category.value} {f.location.file}:{f.location.line} ({f.rule_id})")
    return 0


def _write_report(result: ScanResult, config: Config, report_arg: str) -> None:
    markdown = generate_markdown(result)
    if report_arg == _REPORT_DEFAULT:
        out_dir = config.resolve_path(config.get("report.output_dir", "reports"))
        out_dir.mkdir(parents=True, exist_ok=True)
        slug = _slug(result.metadata.plugin_name or "plugin")
        path = out_dir / f"{slug}_{result.scan_id}.md"
    else:
        path = Path(report_arg).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(markdown, encoding="utf-8")
    print(f"wrote Markdown report to {path}")


def _write_html(result: ScanResult, config: Config, html_arg: str) -> None:
    markup = generate_html(result)
    if html_arg == _REPORT_DEFAULT:
        out_dir = config.resolve_path(config.get("report.output_dir", "reports"))
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{_slug(result.metadata.plugin_name or 'plugin')}_{result.scan_id}.html"
    else:
        path = Path(html_arg).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(markup, encoding="utf-8")
    print(f"wrote HTML report to {path}")


def _slug(name: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-") or "plugin"


def _emit(result: ScanResult, args: argparse.Namespace) -> None:
    if args.json:
        payload = {
            "summary": result.summary(),
            "findings": [f.to_dict() for f in result.findings],
        }
        text = json.dumps(payload, indent=2, ensure_ascii=False)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"wrote JSON results to {args.output}")
        else:
            print(text)
        return

    _print_human(result)


def _print_human(result: ScanResult) -> None:
    meta = result.metadata
    print("=" * 70)
    print(f"Scan: {result.scan_id}  ({result.input_type})")
    print(f"Plugin: {meta.plugin_name or '(unknown)'}  v{meta.version or '?'}")
    print(f"Author: {meta.author or '(unknown)'}")
    counts = result.classified.counts()
    print(
        f"Files: {counts['php']} PHP, {counts['js']} JS, "
        f"{counts['css']} CSS, {counts['secrets']} secret (excluded)"
    )
    print("-" * 70)

    if result.warnings:
        for w in result.warnings:
            print(f"  [warn] {w}")
        print("-" * 70)

    if result.entrypoints:
        public = sum(1 for e in result.entrypoints if e.public)
        print(f"Entrypoints: {len(result.entrypoints)} ({public} unauthenticated)")
        for e in result.entrypoints:
            surface = "PUBLIC" if e.public else "auth"
            guard = "guarded" if (e.has_nonce_check or e.has_capability_check) else "no guard"
            extra = f" cap={e.capability}" if e.capability else ""
            print(f"    [{surface}] {e.type}: {e.identifier} -> {e.callback} ({guard}){extra}")
        print("-" * 70)

    if not result.findings:
        print("No findings.")
    else:
        by_sev: dict[str, int] = {}
        for f in result.findings:
            by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
        print("Findings by severity: " + ", ".join(
            f"{k}={v}" for k, v in sorted(by_sev.items())
        ))
        print("-" * 70)
        for f in result.findings:
            print(f"[{f.severity.value.upper()}] {f.title}")
            print(f"    {f.category.value} | {f.cwe or 'CWE-?'} | confidence={f.confidence.value}")
            print(f"    {f.location.file}:{f.location.line}  ({f.tool.value}: {f.rule_id})")
            if f.entrypoint:
                print(f"    entrypoint: {f.entrypoint}")
            if f.guards:
                print(f"    guards in handler: {', '.join(f.guards)}")
            for reason in f.raw_evidence.get("context_adjustment", []):
                print(f"    ~ {reason}")
            print()
    print("=" * 70)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wp-sec-agent",
        description="WordPress plugin source code security analysis agent",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a plugin ZIP or folder")
    scan.add_argument("path", help="Path to plugin .zip or plugin folder")
    scan.add_argument("--scan-id", help="Explicit scan id (default: timestamp)")
    scan.add_argument("--config", help="Path to a default.yaml config override")
    scan.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    scan.add_argument("--output", "-o", help="Write JSON results to this file")
    scan.add_argument(
        "--report",
        nargs="?",
        const=_REPORT_DEFAULT,
        help="Write a Markdown report (optional path; default: reports/<plugin>_<scan>.md)",
    )
    scan.add_argument(
        "--html",
        nargs="?",
        const=_REPORT_DEFAULT,
        help="Write a self-contained HTML report (optional path; default: reports/<plugin>_<scan>.html)",
    )
    scan.add_argument(
        "--llm",
        action="store_true",
        help="Enable the LLM review layer (validates findings; needs a provider/key)",
    )
    scan.add_argument(
        "--llm-provider",
        choices=["anthropic", "openai", "mock"],
        help="LLM provider to use (default from config)",
    )
    scan.add_argument(
        "--rag",
        action="store_true",
        help="Retrieve trusted security knowledge into the LLM review (implies --llm)",
    )
    scan.add_argument(
        "--save",
        action="store_true",
        help="Persist the scan and findings to the Finding DB (SQLite)",
    )
    scan.set_defaults(func=_cmd_scan)

    hist = sub.add_parser("history", help="List stored scans from the Finding DB")
    hist.add_argument("--config", help="Path to a default.yaml config override")
    hist.set_defaults(func=_cmd_history)

    diff = sub.add_parser("diff", help="Diff findings between two stored scans")
    diff.add_argument("old", help="Older scan id")
    diff.add_argument("new", help="Newer scan id")
    diff.add_argument("--config", help="Path to a default.yaml config override")
    diff.set_defaults(func=_cmd_diff)

    return parser


def main(argv: list[str] | None = None) -> int:
    _load_dotenv()  # make a project-root .env available to providers
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
