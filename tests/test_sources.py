from __future__ import annotations

from pathlib import Path

from govverify import agencies
from govverify.sources import SOURCES, Q

ROOT = Path(__file__).parents[1]


def test_every_quote_has_a_source() -> None:
    for q in Q.values():
        assert q.source in SOURCES
        assert q.text == q.text.strip()


def test_sources_doc_lists_every_url() -> None:
    doc = (ROOT / "docs" / "sources.md").read_text(encoding="utf-8")
    for s in SOURCES.values():
        assert s.url in doc, s.key


def test_agency_hosts_are_in_fixture(registry: object) -> None:
    from govverify.registry import Registry

    assert isinstance(registry, Registry)
    for a in agencies.load():
        for reg in a.registrables:
            assert reg in registry, reg


def test_ftc_alert_facts_quoted() -> None:
    assert "more than 1 million reports" in Q["alert_reports"].text
    assert "$3.5 billion" in Q["alert_reports"].text
    assert "more than 30 FTC imposter websites" in Q["alert_removals"].text
    assert "ReportFraud.ftc.gov" in Q["alert_gov"].text


def test_bitcoin_atm_spotlight_uses_byline_date() -> None:
    # The byline reads "By Emma Fletcher September 3, 2024"; the page metadata says 2024-08-14.
    assert SOURCES["ftc-btm"].date == "2024-09-03"
    docs = (ROOT / "docs" / "sources.md").read_text(encoding="utf-8")
    assert "September 3, 2024" in docs
    assert "August 2024" not in docs
