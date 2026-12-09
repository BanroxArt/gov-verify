"""Command line: govverify check | batch | host | rules."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import __version__, agencies, script
from .hosts import SuffixList, parse
from .registry import Registry
from .sources import SOURCES, Q
from .verify import Case, Checker, Report

EXIT = {"consistent": 0, "unverified": 3, "impostor_likely": 2}


def _checker(a: argparse.Namespace) -> Checker:
    regs = [Registry.load(Path(p)) for p in a.dotgov or []]
    return Checker(
        Registry.merge(regs) if regs else None,
        agencies.load(Path(a.agencies) if a.agencies else None),
        SuffixList.load(Path(a.psl)) if a.psl else None,
    )


def _print_report(r: Report, quotes: bool) -> None:
    print(f"{r.case_id + ': ' if r.case_id else ''}{r.disposition.upper()}")
    if r.claimed_agencies:
        print(f"  claims to be: {', '.join(r.claimed_agencies)}")
    for f in r.findings:
        print(f"  [{f.severity:4}] {f.rule}: {f.message}")
        if f.subject and f.subject not in ("text", "case", "page"):
            print(f"         {f.subject}")
        if f.evidence.get("excerpt"):
            print(f"         said: {f.evidence['excerpt']}")
        if quotes:
            for q in f.quotes[:1]:
                s = SOURCES[q.source]
                print(f'         source: "{q.text}" ({s.title}, {s.url})')
    if r.negated_matches:
        print(f"  {r.negated_matches} match(es) skipped because the sentence negated them")
    if r.note:
        print()
        print("Read to the customer:")
        print(r.note)


def _read(p: str | None) -> str:
    if not p:
        return ""
    if p == "-":
        return sys.stdin.read()
    return Path(p).read_text(encoding="utf-8", errors="replace")


def cmd_check(a: argparse.Namespace) -> int:
    c = _checker(a)
    case = Case(
        urls=list(a.url or []),
        from_=a.from_addr or "",
        reply_to=a.reply_to or "",
        auth_results=a.auth_results or "",
        page_html=_read(a.page) if a.page else None,
        page_url=a.page_url or "",
        text=" ".join(t for t in [a.text or "", _read(a.text_file)] if t),
        agency=a.agency or "",
    )
    r = c.check(case)
    if a.json:
        print(json.dumps(r.to_json(), indent=2, ensure_ascii=False))
    else:
        _print_report(r, not a.no_quotes)
    return EXIT[r.disposition]


def _jsonl(path: Path) -> Iterator[tuple[int, dict[str, Any]]]:
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                row = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{n}: {e.msg}") from e
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{n}: expected a JSON object")
            yield n, row


def case_from_row(row: dict[str, Any], base: Path) -> Case:
    urls = row.get("urls", row.get("url", []))
    if isinstance(urls, str):
        urls = [urls]
    page = row.get("page_file")
    text = str(row.get("text", ""))
    if row.get("text_file"):
        text = (text + " " + (base / str(row["text_file"])).read_text(encoding="utf-8")).strip()
    return Case(
        id=str(row.get("id", "")),
        urls=[str(u) for u in urls],
        from_=str(row.get("from", "")),
        reply_to=str(row.get("reply_to", "")),
        auth_results=str(row.get("auth_results", "")),
        page_html=(base / str(page)).read_text(encoding="utf-8", errors="replace") if page else None,
        page_url=str(row.get("page_url", "")),
        text=text,
        agency=str(row.get("agency", "")),
    )


def cmd_batch(a: argparse.Namespace) -> int:
    c = _checker(a)
    path = Path(a.cases)
    counts: dict[str, int] = {}
    worst = 0
    for _, row in _jsonl(path):
        r = c.check(case_from_row(row, path.parent))
        counts[r.disposition] = counts.get(r.disposition, 0) + 1
        if r.disposition == "impostor_likely":
            worst = 2
        print(json.dumps(r.to_json(), ensure_ascii=False))
    print(json.dumps({"summary": counts}), file=sys.stderr)
    return worst


def cmd_host(a: argparse.Namespace) -> int:
    psl = SuffixList.load(Path(a.psl)) if a.psl else None
    for raw in a.value:
        print(json.dumps(parse(raw, psl).to_json(), ensure_ascii=False))
    return 0


def cmd_rules(a: argparse.Namespace) -> int:
    rows: list[dict[str, Any]] = []
    for r in script.RULES:
        rows.append({"rule": r.id, "what": r.title, "quotes": [q.to_json() for q in r.quotes]})
    for key in ("alert_gov", "alert_tlds", "alert_clone", "alert_protect"):
        rows.append({"quote": Q[key].to_json()})
    print(json.dumps(rows, indent=2, ensure_ascii=False))
    return 0


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--dotgov",
        action="append",
        help="CISA dotgov CSV (current-federal.csv or current-full.csv); repeatable",
    )
    p.add_argument("--psl", help="public_suffix_list.dat, for exact registrable domains off .gov")
    p.add_argument("--agencies", help="replacement for the built-in reviewed agency list (TOML)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="govverify", description="Is this government contact real?")
    ap.add_argument("--version", action="version", version=f"govverify {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="check one case")
    _common(c)
    c.add_argument("--url", action="append", help="a link the customer was sent or typed; repeatable")
    c.add_argument("--from", dest="from_addr", help="From header, e.g. 'FTC Refunds <agent@example.test>'")
    c.add_argument("--reply-to", help="Reply-To header")
    c.add_argument("--auth-results", help="Authentication-Results header from the receiving server")
    c.add_argument("--page", help="saved HTML of the page (never fetched by this tool)")
    c.add_argument("--page-url", help="the address the saved page came from")
    c.add_argument("--text", help="what the customer was told, in their or the agent's words")
    c.add_argument("--text-file", help="file with the same; '-' reads stdin")
    c.add_argument("--agency", help="the agency the contact claimed to be, e.g. FTC")
    c.add_argument("--json", action="store_true")
    c.add_argument("--no-quotes", action="store_true", help="text output without the source quotes")
    c.set_defaults(func=cmd_check)

    b = sub.add_parser("batch", help="check a JSONL file of cases; prints one JSON report per line")
    _common(b)
    b.add_argument("cases")
    b.set_defaults(func=cmd_batch)

    h = sub.add_parser("host", help="show how a URL or host is parsed")
    h.add_argument("value", nargs="+")
    h.add_argument("--psl")
    h.set_defaults(func=cmd_host)

    r = sub.add_parser("rules", help="list the script rules with the FTC sentences they carry")
    r.set_defaults(func=cmd_rules)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        rc: int = a.func(a)
    except (OSError, ValueError) as e:
        print(f"govverify: {e}", file=sys.stderr)
        return 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
