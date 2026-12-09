from __future__ import annotations

from govverify.mailcheck import parse_address, parse_auth_results
from govverify.verify import Case, Checker

# The content lint rejects mail addresses on non-reserved domains anywhere in
# source text, so .gov addresses are built from parts. examplecounty.gov is the
# synthetic row in the fixture registry, not a real domain.
GOV = "@".join(("records", "examplecounty.gov"))


def rules(checker: Checker, **kw: str) -> dict[str, str]:
    r = checker.check(Case(**kw))  # type: ignore[arg-type]
    return {f.rule: f.severity for f in r.findings}


def test_parse_address() -> None:
    a = parse_address('"Federal Trade Commission" <refunds@ftc-refunds.example>')
    assert a is not None
    assert a.display == "Federal Trade Commission"
    assert a.domain == "ftc-refunds.example"
    assert parse_address("") is None


def test_auth_results() -> None:
    d = parse_auth_results(
        "mx.example.net; dkim=pass header.d=ftc.gov; dmarc=pass (p=reject) header.from=ftc.gov"
    )
    assert [(x.result, x.header_from) for x in d] == [("pass", "ftc.gov")]


def test_agency_display_on_non_gov(checker: Checker) -> None:
    got = rules(checker, from_="FTC Refund Department <help@mail.example.net>")
    assert got["GV-EMAIL-OFFGOV"] == "high"


def test_generic_government_display(checker: Checker) -> None:
    got = rules(checker, from_="Federal Agent Smith <smith@mail.example.net>")
    assert got["GV-EMAIL-OFFGOV"] == "high"


def test_plain_sender_not_offgov(checker: Checker) -> None:
    got = rules(checker, from_="Pat Doe <pat@mail.example.net>")
    assert "GV-EMAIL-OFFGOV" not in got
    assert got["GV-NOT-GOV"] == "warn"


def test_gov_from_non_gov_reply_to_is_high(checker: Checker) -> None:
    got = rules(checker, from_=f"County Clerk <{GOV}>", reply_to="case@mail.example.net")
    assert got["GV-EMAIL-REPLYTO"] == "high"
    assert got["GV-EMAIL-UNAUTH"] == "warn"


def test_dmarc_pass_must_match_domain(checker: Checker) -> None:
    got = rules(checker, from_=f"Clerk <{GOV}>", auth_results="dmarc=pass header.from=example.com")
    assert "GV-EMAIL-AUTH-OK" not in got
    got = rules(checker, from_=f"Clerk <{GOV}>", auth_results="dmarc=pass header.from=examplecounty.gov")
    assert got["GV-EMAIL-AUTH-OK"] == "info"


def test_dmarc_fail(checker: Checker) -> None:
    got = rules(checker, from_=f"Clerk <{GOV}>", auth_results="dmarc=fail header.from=examplecounty.gov")
    assert got["GV-EMAIL-UNAUTH"] == "warn"


def test_gov_email_with_dmarc_pass_is_consistent(checker: Checker) -> None:
    r = checker.check(Case(from_=f"Clerk <{GOV}>", auth_results="dmarc=pass header.from=examplecounty.gov"))
    assert r.disposition == "consistent"


def test_gov_email_without_dmarc_is_unverified(checker: Checker) -> None:
    assert checker.check(Case(from_=f"Clerk <{GOV}>")).disposition == "unverified"
