from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from govverify import agencies
from govverify.hosts import parse
from govverify.lookalike import SeedIndex, damerau, fold
from govverify.registry import Registry


@pytest.fixture(scope="module")
def seeds(registry: Registry) -> SeedIndex:
    return SeedIndex(set(registry.domains), agencies.load())


def best(seeds: SeedIndex, url: str) -> tuple[str, str, bool] | None:
    hits = seeds.check(parse(url))
    return (hits[0].how, hits[0].seed, hits[0].strong) if hits else None


@pytest.mark.parametrize(
    ("url", "how", "seed"),
    [
        ("ftc.gov.refunds.example.com", "gov-inside", "ftc.gov"),
        ("reportfraud.ftc.gov.claims.example", "gov-inside", "reportfraud.ftc.gov"),
        ("www.irs.gov.example.org", "gov-inside", "irs.gov"),
        ("ftc-gov.example", "concatenated", "ftc.gov"),
        ("ftcgov.example", "concatenated", "ftc.gov"),
        ("myssagov.example", "concatenated", "ssa.gov"),
        ("reportfraudftc.example.com", "concatenated", "reportfraud.ftc.gov"),
        ("report-fraud-ftc.example", "concatenated", "reportfraud.ftc.gov"),
        ("identitytheft-help.example", "portal-word", "identitytheft"),
        ("reportfruad.example", "portal-word", "reportfraud"),
        ("identity-theft.example", "portal-word", "identitytheft"),
        ("consumerfinance-refund.example", "portal-word", "consumerfinance"),
        ("ft\u0441.gov", "confusable-gov", "ftc.gov"),
        ("ftc.g\u043ev", "confusable-gov", "ftc.gov"),
        ("fdic-gov.example", "concatenated", "fdic.gov"),
        ("ftcgovrefund.example", "concatenated", "ftc.gov"),
        ("ftc-gov-xyz.example", "concatenated", "ftc.gov"),
    ],
)
def test_strong_lookalikes(seeds: SeedIndex, url: str, how: str, seed: str) -> None:
    assert best(seeds, url) == (how, seed, True)


@pytest.mark.parametrize(
    "url", ["ftc-refunds.example", "irs-help.example", "ftcrefund.example", "fbi.example"]
)
def test_short_name_is_weak(seeds: SeedIndex, url: str) -> None:
    got = best(seeds, url)
    assert got is not None
    assert got[0] == "short-name"
    assert got[2] is False


@pytest.mark.parametrize(
    "url",
    [
        "ftc.gov",
        "reportfraud.ftc.gov",
        "thaigovernment.example",
        "secondhand.example",
        "soccer.example",
        "firstbank.example",
        "giftcards.example",
        "treasure.example",
        "news.example",
        "governance.example.org",
        "fraudprevention.example",
        "cagovernment.example",
        "texasgovernor.example",
        "govdeals.example",
    ],
)
def test_not_lookalikes(seeds: SeedIndex, url: str) -> None:
    assert seeds.check(parse(url)) == []


def test_unlisted_gov_label_inside_is_weak(seeds: SeedIndex) -> None:
    hits = seeds.check(parse("notreal.gov.example.com"))
    assert [(h.how, h.strong) for h in hits] == [("gov-label-inside", False)]


def test_registry_seeds_cover_unreviewed_domains(seeds: SeedIndex) -> None:
    # fincen.gov is in the fixture registry; no portal word is reviewed for it.
    assert best(seeds, "fincen-gov.example") == ("concatenated", "fincen.gov", True)


def test_fold() -> None:
    assert fold("r\u0435portfr\u0430ud") == "reportfraud"
    assert fold("1rs") == "lrs"
    assert fold("f\u00f1c") == "fnc"


@given(st.text(alphabet="abcdefghij", max_size=12), st.text(alphabet="abcdefghij", max_size=12))
def test_damerau_symmetric_and_bounded(a: str, b: str) -> None:
    d = damerau(a, b, 3)
    assert d == damerau(b, a, 3)
    assert 0 <= d <= 4
    assert (d == 0) == (a == b)


@given(st.from_regex(r"[a-z]{1,8}", fullmatch=True))
def test_random_words_on_example_never_strong_unless_seeded(seeds: SeedIndex, w: str) -> None:
    hits = seeds.check(parse(f"{w}.example"))
    for h in hits:
        if h.strong:
            assert h.how in ("portal-word", "concatenated")
