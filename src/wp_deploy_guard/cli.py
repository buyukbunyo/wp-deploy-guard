"""Command line interface; all reports are sent to standard output."""
import argparse
import html
import json
import sys

from . import __version__
from .core import AuditError, compare, inventory_report, scan


def _markdown(report: dict) -> str:
    # A fenced JSON payload keeps filenames from becoming Markdown/HTML markup.
    payload = json.dumps(report, indent=2, ensure_ascii=True).replace("`", "\\u0060").replace("~", "\\u007e")
    lines = ["# WP Deploy Guard report", "", f"Scope: {report['scope']}", ""]
    if report["kind"] == "comparison":
        lines.extend([f"- {k}: {v}" for k, v in report["summary"].items()])
        lines.extend([f"- Unexpected skips: {report['unexpected_skips']}", ""])
    else:
        lines.extend([f"Files hashed: {report['file_count']}", ""])
    return "\n".join(lines + ["```json", payload, "```"])


def render(report: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=True)
    if fmt == "markdown":
        return _markdown(report)
    if fmt == "html":
        # Static report: no JavaScript, external resources or unescaped filenames.
        payload = html.escape(json.dumps(report, indent=2, ensure_ascii=True))
        summary = report.get("summary", {"file_count": report.get("file_count", 0)})
        metrics = "".join(f"<li>{html.escape(k)}: {v}</li>" for k, v in summary.items())
        return ('<!doctype html><html lang="en"><meta charset="utf-8"><title>WP Deploy Guard</title>'
                '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
                '<style>body{font:16px system-ui;max-width:960px;margin:2rem auto;padding:1rem;color:#172337}pre{background:#f1f4f8;padding:1rem;overflow:auto}li{margin:.4rem 0}</style>'
                f'<h1>WP Deploy Guard report</h1><ul>{metrics}</ul><pre>{payload}</pre></html>')
    return json.dumps(report, indent=2, ensure_ascii=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("scan", "compare"):
        p = sub.add_parser(command)
        p.add_argument("source", help="Local WordPress directory")
        if command == "compare":
            p.add_argument("target", help="Local target directory")
        p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Additional case-sensitive relative path glob; repeatable")
        p.add_argument("--generic", action="store_true", help="Allow non-WordPress directories")
        p.add_argument("--format", choices=("json", "markdown", "html"), default="json")
    args = parser.parse_args(argv)
    try:
        opts = {"excludes": tuple(args.exclude), "require_wordpress": not args.generic}
        a = scan(args.source, **opts)
        if args.command == "scan":
            report = inventory_report(a)
            code = 2 if any(s["reason"] in {"link-or-reparse-point", "special-file"} for s in a.skipped) else 0
        else:
            report = compare(a, scan(args.target, **opts))
            code = 2 if report["unexpected_skips"] else 1 if report["changes"] else 0
        print(render(report, args.format))
        return code
    except (AuditError, OSError, RecursionError) as e:
        print(f"Audit incomplete: {e}", file=sys.stderr)
        return 2
