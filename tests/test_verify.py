from __future__ import annotations

import json

import pytest

from govverify.__main__ import case_from_row
from govverify.verify import Case, Checker

from .conftest import EXAMPLES

EXPECTED = {
    "real-portal": "consistent",
    "unlisted-gov": "unverified",
    "userinfo-trick": "impostor_likely",
    "gov-inside": "impostor_likely",
    "concat": "impostor_likely",
    "agency-email-off-gov": "impostor_likely",
    "cloned-page": "impostor_likely",
    "real-page": "consistent",
    "news-article": "unverified",
    "script": "impostor_likely",
    "crypto-atm": "impostor_likely",
    "no-agency": "unverified",
}


def rows() -> list[dict[str, str]]:
    lines = (EXAMPLES / "cases.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(x) for x in lines if x.strip()]


@pytest.mark.parametrize("row", rows(), ids=lambda r: str(r["id"]))
def test_examples(checker: Checker, row: dict[str, str]) -> None:
    r = checker.check(case_from_row(row, EXAMPLES))
    assert r.disposition == EXPECTED[row["id"]], [f.rule for f in r.findings]


def test_examples_cover_expected() -> None:
    assert {r["id"] for r in rows()} == set(EXPECTED)


def test_unlisted_gov_is_never_impostor(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://permits.examplecity-unlisted.gov/"]))
    assert r.disposition == "unverified"
    f = next(f for f in r.findings if f.rule == "GV-GOV-UNLISTED")
    assert "current-full.csv" not in f.message  # fixture includes a county row
    assert "Not listed is not the same as fake." in f.message


def test_federal_only_registry_points_to_full_file() -> None:
    from govverify import agencies
    from govverify.registry import Registry

    reg = Registry.parse(
        "Domain name,Domain type,Organization name\nftc.gov,Federal - Executive,Federal Trade Commission\n",
        "current-federal.csv",
    )
    r = Checker(reg, agencies.load()).check(Case(urls=["https://www.examplecounty-unlisted.gov/"]))
    msg = next(f.message for f in r.findings if f.rule == "GV-GOV-UNLISTED")
    assert "current-full.csv" in msg


def test_no_registry_loaded(bare_checker: Checker) -> None:
    r = bare_checker.check(Case(urls=["https://ftc.gov/"]))
    assert r.disposition == "unverified"
    assert {f.rule for f in r.findings} == {"GV-GOV-NOREGISTRY"}


def test_lookalikes_still_work_without_registry(bare_checker: Checker) -> None:
    r = bare_checker.check(Case(urls=["https://reportfraud.ftc.gov.claims.example/"]))
    assert r.disposition == "impostor_likely"


def test_org_mismatch(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://www.irs.gov/"], agency="FTC"))
    f = next(f for f in r.findings if f.rule == "GV-GOV-ORG")
    assert "Internal Revenue Service" in f.message or "Treasury" in f.message
    assert r.disposition == "unverified"


def test_org_match_by_suborganization(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://www.irs.gov/"], agency="IRS"))
    assert r.disposition == "consistent"


def test_page_without_url(checker: Checker) -> None:
    html = (EXAMPLES / "pages" / "reportfraud-clone.html").read_text(encoding="utf-8")
    r = checker.check(Case(page_html=html))
    sev = {f.rule: f.severity for f in r.findings}
    assert sev["GV-PAGE-NOHOST"] == "warn"
    assert sev["GV-BRAND-OFFGOV"] == "warn"
    # The form posts to a non-.gov host, which is checked on its own.
    assert sev["GV-NOT-GOV"] == "warn"


def test_form_without_gov_claim_is_warn(checker: Checker) -> None:
    html = "<form><label for=s>SSN</label><input id=s name=s></form>"
    r = checker.check(Case(page_html=html, page_url="https://apply.example.com/"))
    assert {f.rule: f.severity for f in r.findings}["GV-FORM-OFFGOV"] == "warn"


def test_form_with_claimed_agency_is_high(checker: Checker) -> None:
    html = "<form><label for=s>SSN</label><input id=s name=s></form>"
    r = checker.check(Case(page_html=html, page_url="https://apply.example.com/", agency="FTC"))
    assert {f.rule: f.severity for f in r.findings}["GV-FORM-OFFGOV"] == "high"


def test_ftc_named_tld_gets_quote(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://reportfraudftc.example.com/"]))
    f = next(f for f in r.findings if f.rule == "GV-LOOKALIKE")
    assert f.evidence["ftc_named_tld"] is True
    assert any(".com, .org, .us, or .online" in q.text for q in f.quotes)
    r = checker.check(Case(urls=["https://reportfraudftc.example/"]))
    f = next(f for f in r.findings if f.rule == "GV-LOOKALIKE")
    assert f.evidence["ftc_named_tld"] is False


def test_intervention_note(checker: Checker) -> None:
    r = checker.check(
        Case(
            text="The FTC agent told me to move my money to a safe account.",
            urls=["https://ftc-gov.example/"],
        )
    )
    assert r.disposition == "impostor_likely"
    assert "ReportFraud.ftc.gov" in r.note
    assert "badge" in r.note
    assert "the Federal Trade Commission" in r.note
    assert "GV-" not in r.note


def test_consistent_has_no_note(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://reportfraud.ftc.gov/"]))
    assert r.disposition == "consistent"
    assert r.note == ""


def test_empty_case(checker: Checker) -> None:
    r = checker.check(Case())
    assert r.disposition == "unverified"
    assert [f.rule for f in r.findings] == ["GV-NO-ANCHOR"]


def test_findings_sorted_worst_first(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://reportfraud.ftc.gov/", "https://ftc-gov.example/", "news.example"]))
    order = {"high": 0, "warn": 1, "info": 2}
    sev = [order[f.severity] for f in r.findings]
    assert sev == sorted(sev)


def test_json_round_trip(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://ftc-gov.example/"], text="buy gift cards for the IRS"))
    j = json.loads(json.dumps(r.to_json()))
    assert j["disposition"] == "impostor_likely"
    assert all(q["url"].startswith("https://") for f in j["findings"] for q in f["quotes"])


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example\\@reportfraud.ftc.gov",
        "https://evil.example\\/reportfraud.ftc.gov",
        "https://evil.example/\\reportfraud.ftc.gov",
        "https://evil.example\\%40reportfraud.ftc.gov",
        "https:/\\evil.example\\@reportfraud.ftc.gov",
        "https:\\\\evil.example\\@reportfraud.ftc.gov",
    ],
)
def test_backslash_disguise_is_impostor_likely(checker: Checker, url: str) -> None:
    r = checker.check(Case(urls=[url]))
    assert r.disposition == "impostor_likely"
    f = next(f for f in r.findings if f.rule == "GV-HOST-BACKSLASH")
    assert f.severity == "high"
    assert f.evidence["host"] == "evil.example"
    assert f.evidence["shown_in_path"] == ["reportfraud.ftc.gov"]
    assert "urlsplit" in f.message
    assert "opens a different site" in r.note


def test_userinfo_and_backslash_forms_agree(checker: Checker) -> None:
    a = checker.check(Case(urls=["https://reportfraud.ftc.gov@evil.example/"]))
    b = checker.check(Case(urls=["https://evil.example\\@reportfraud.ftc.gov"]))
    assert a.disposition == b.disposition == "impostor_likely"


def test_backslash_with_gov_host_is_not_flagged(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://reportfraud.ftc.gov\\@evil.example"]))
    assert not any(f.rule == "GV-HOST-BACKSLASH" for f in r.findings)
    assert r.disposition == "consistent"


def test_encoded_backslash_before_at_is_userinfo(checker: Checker) -> None:
    # "%5C" is not a slash; the literal "@" separates user info from the host.
    r = checker.check(Case(urls=["https://evil.example%5C" + "@" + "reportfraud.ftc.gov"]))
    assert any(f.rule == "GV-HOST-USERINFO" for f in r.findings)
    assert not any(f.rule == "GV-HOST-BACKSLASH" for f in r.findings)


def test_encoded_backslash_and_encoded_at_is_not_consistent(checker: Checker) -> None:
    r = checker.check(Case(urls=["https://evil.example%5c%40reportfraud.ftc.gov"]))
    assert r.disposition == "unverified"
    assert any(f.rule == "GV-HOST-INVALID" for f in r.findings)


def _backslash(checker: Checker, url: str) -> list:
    return [f for f in checker.check(Case(urls=[url])).findings if f.rule == "GV-HOST-BACKSLASH"]


@pytest.mark.parametrize("checker_name", ["checker", "bare_checker"])
@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example\\@notreal-agency-xyz.gov",
        "https://evil.example\\@notreal-agency-xyz.gov/",
        "https://evil.example\\/notreal-agency-xyz.gov",
        "https://evil.example\\@energy.gov",
        "https:\\\\evil.example\\@notreal-agency-xyz.gov",
    ],
)
def test_backslash_fires_for_unlisted_gov_name_in_path(
    request: pytest.FixtureRequest, checker_name: str, url: str
) -> None:
    # A .gov name in the path is a disguise whether or not a loaded registry lists it.
    checker: Checker = request.getfixturevalue(checker_name)
    r = checker.check(Case(urls=[url]))
    assert r.disposition == "impostor_likely"
    f = next(f for f in r.findings if f.rule == "GV-HOST-BACKSLASH")
    assert f.severity == "high"
    assert f.evidence["host"] == "evil.example"
    assert f.evidence["shown_kinds"] == ["gov"]
    assert "(a name ending in .gov)" in f.message


@pytest.mark.parametrize("checker_name", ["checker", "bare_checker"])
@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example\\@ftc.gov.evil.example",
        "https://evil.example\\@irs.gov.evil.example",
        "https://evil.example\\@ftc-gov.example",
    ],
)
def test_backslash_lookalike_in_path_is_called_a_lookalike(
    request: pytest.FixtureRequest, checker_name: str, url: str
) -> None:
    checker: Checker = request.getfixturevalue(checker_name)
    found = _backslash(checker, url)
    assert len(found) == 1
    f = found[0]
    assert f.evidence["shown_kinds"] == ["lookalike"]
    assert "(a look-alike of a .gov name)" in f.message
    assert "(a name ending in .gov)" not in f.message


def test_backslash_mixed_path_describes_each_name(checker: Checker) -> None:
    found = _backslash(checker, "https://evil.example\\@ftc.gov.evil.example\\@irs.gov")
    assert len(found) == 1
    f = found[0]
    assert f.evidence["shown_in_path"] == ["ftc.gov.evil.example", "irs.gov"]
    assert f.evidence["shown_kinds"] == ["lookalike", "gov"]
    assert (
        "ftc.gov.evil.example (a look-alike of a .gov name), irs.gov (a name ending in .gov) are" in f.message
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://reportfraud.ftc.gov\\@irs.gov",
        "https://reportfraud.ftc.gov\\@evil.example",
        "https://irs.gov\\evil.example/",
    ],
)
def test_backslash_is_not_flagged_when_the_real_host_is_gov(checker: Checker, url: str) -> None:
    # The browser goes to a .gov host, so the path cannot be dressing the link up as one.
    assert _backslash(checker, url) == []
    assert checker.check(Case(urls=[url])).disposition == "consistent"


def test_backslash_with_no_gov_name_in_path_is_not_flagged(checker: Checker) -> None:
    assert _backslash(checker, "https://evil.example\\login/") == []
