from __future__ import annotations

import string
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from govverify.hosts import SuffixList, parse, refang, registrable_of

DATA = Path(__file__).parent / "data"


@pytest.mark.parametrize(
    ("raw", "host", "registrable"),
    [
        ("https://reportfraud.ftc.gov/", "reportfraud.ftc.gov", "ftc.gov"),
        ("REPORTFRAUD.FTC.GOV.", "reportfraud.ftc.gov", "ftc.gov"),
        ("ftc.gov:443/path?x=1", "ftc.gov", "ftc.gov"),
        ("//ftc.gov/x", "ftc.gov", "ftc.gov"),
        ("mailto:someone@help.example", "help.example", "help.example"),
        ("https://ftc.gov.refunds.example.com/claim", "ftc.gov.refunds.example.com", "example.com"),
        ("https://a.b.example.co.uk/", "a.b.example.co.uk", "example.co.uk"),
        ("ftc\u3002gov", "ftc.gov", "ftc.gov"),
        ("https://ftc.gov%2erefunds.example.com/", "ftc.gov.refunds.example.com", "example.com"),
        ("https://\uff26\uff34\uff23.gov/", "ftc.gov", "ftc.gov"),
        ("https://ftc.gov\t.example.com/", "ftc.gov.example.com", "example.com"),
    ],
)
def test_parse(raw: str, host: str, registrable: str) -> None:
    h = parse(raw)
    assert h.host == host
    assert h.registrable == registrable


def test_userinfo_is_not_the_host() -> None:
    h = parse("https://reportfraud.ftc.gov@collect.example.invalid/form")
    assert h.host == "collect.example.invalid"
    assert h.userinfo == "reportfraud.ftc.gov"
    assert "userinfo" in h.notes


def test_last_at_sign_wins() -> None:
    h = parse("https://a@b@collect.example.invalid/")
    assert h.host == "collect.example.invalid"
    assert h.userinfo == "a@b"


def test_backslash_ends_the_host_like_a_browser() -> None:
    # urlsplit alone would say the host is reportfraud.ftc.gov here.
    h = parse("https://collect.example.invalid\\@reportfraud.ftc.gov/")
    assert h.host == "collect.example.invalid"
    assert "backslash_as_slash" in h.notes


def test_fragment_before_at() -> None:
    assert parse("https://collect.example.invalid#@ftc.gov").host == "collect.example.invalid"


def test_trailing_dot_noted() -> None:
    h = parse("https://ftc.gov./")
    assert h.host == "ftc.gov"
    assert "trailing_dot" in h.notes


def test_punycode_round_trip() -> None:
    h = parse("https://xn--ft-pmc.gov/")
    assert h.unicode == "ft\u0441.gov"
    assert h.mixed_script_labels == ["ft\u0441"]
    u = parse("https://ft\u0441.gov/")
    assert u.host == "xn--ft-pmc.gov"
    assert "idn" in u.notes


def test_bad_punycode_is_noted_not_raised() -> None:
    h = parse("https://xn--zz.example/")
    assert "punycode_invalid" in h.notes or h.unicode


def test_ip_hosts() -> None:
    assert parse("http://192.0.2.10/login").is_ip
    assert parse("http://[2001:db8::1]:8080/").is_ip
    assert parse("http://0x7f.1/").is_ip


@pytest.mark.parametrize(
    ("raw", "out"),
    [("hxxps://ftc[.]gov", "https://ftc.gov"), ("ftc(dot)gov", "ftc.gov"), ("ftc[dot]gov", "ftc.gov")],
)
def test_refang(raw: str, out: str) -> None:
    assert refang(raw)[0] == out


def test_gov_is_single_label_suffix() -> None:
    assert registrable_of("a.b.c.ftc.gov") == ("ftc.gov", "gov")


def test_public_suffix_file() -> None:
    psl = SuffixList.load(DATA / "psl-fixture.dat")
    assert registrable_of("x.y.co.example", psl) == ("y.co.example", "co.example")
    assert registrable_of("x.y.z.wild.example", psl) == ("y.z.wild.example", "z.wild.example")
    assert registrable_of("x.keep.wild.example", psl) == ("keep.wild.example", "wild.example")
    assert registrable_of("site.pages.example", psl) == ("site.pages.example", "pages.example")
    assert registrable_of("ftc.gov.site.pages.example", psl)[0] == "site.pages.example"
    assert registrable_of("reportfraud.ftc.gov", psl) == ("ftc.gov", "gov")


def test_host_that_is_a_suffix() -> None:
    assert registrable_of("com") == ("com", "com")


# Property tests ------------------------------------------------------------

label = st.text(alphabet=string.ascii_lowercase + string.digits, min_size=1, max_size=12).filter(
    lambda s: not s.isdigit()
)
hostname = st.lists(label, min_size=2, max_size=5).map(".".join)


@given(st.text(max_size=200))
@settings(max_examples=400)
def test_parse_never_raises(s: str) -> None:
    h = parse(s)
    assert isinstance(h.host, str)
    if h.registrable and not h.is_ip:
        assert h.host == h.registrable or h.host.endswith("." + h.registrable)


@given(hostname, hostname, st.sampled_from(["http", "https"]))
def test_userinfo_never_becomes_host(user: str, host: str, scheme: str) -> None:
    h = parse(f"{scheme}://{user}@{host}/path")
    assert h.host == host
    assert h.userinfo == user


@given(hostname)
def test_trailing_dot_and_case_do_not_matter(host: str) -> None:
    assert parse(host.upper() + ".").host == parse(host).host == host


@given(hostname)
def test_parse_is_idempotent(host: str) -> None:
    once = parse("https://" + host + "/x?y#z")
    assert parse(once.host).host == once.host


@given(st.lists(label, min_size=1, max_size=4))
def test_gov_registrable_is_two_labels(labels: list[str]) -> None:
    h = parse(".".join([*labels, "gov"]))
    assert h.registrable == ".".join([labels[-1], "gov"])
    assert h.is_gov


@given(hostname, hostname)
def test_backslash_never_moves_host(a: str, b: str) -> None:
    assert parse(f"https://{a}\\@{b}/").host == a


@given(st.text(alphabet=st.characters(categories=("L", "N"), max_codepoint=0x2FFF), min_size=1, max_size=15))
@settings(max_examples=300)
def test_unicode_labels_round_trip(s: str) -> None:
    h = parse(f"https://{s}.example/")
    if h.host and not h.is_ip and "idna_invalid" not in h.notes:
        assert h.host.isascii()
        assert parse(h.host).host == h.host


# Compatibility dots, forbidden host characters, scheme slashes ----------------


@pytest.mark.parametrize(
    "raw",
    [
        "0\u2025A",  # U+2025 TWO DOT LEADER, NFKC ".."
        "https://0\u2025a.com/",
        "https://a\u2024b.com/",  # U+2024 ONE DOT LEADER
        "https://a\u2026b.com/",  # U+2026 HORIZONTAL ELLIPSIS
        "https://a\ufe52b.com/",  # U+FE52 SMALL FULL STOP
        "https://a\ufe30b.com/",  # U+FE30 vertical two-dot leader
        "https://a\u2488b.com/",  # U+2488 DIGIT ONE FULL STOP
        "https://a\u33c2b.com/",  # U+33C2 SQUARE AM
    ],
)
def test_compat_dots_are_not_turned_into_label_separators(raw: str) -> None:
    h = parse(raw)
    assert h.host == ""
    assert h.registrable == ""
    assert "disallowed_dot" in h.notes


@pytest.mark.parametrize("dot", ["\u3002", "\uff0e", "\uff61"])
def test_uts46_full_stops_still_count_as_dots(dot: str) -> None:
    h = parse(f"https://ftc{dot}gov/")
    assert h.host == "ftc.gov"
    assert h.registrable == "ftc.gov"


def test_regression_two_dot_leader_property() -> None:
    # The input hypothesis shrank to when test_parse_never_raises failed.
    h = parse("0\u2025A")
    assert (
        not (h.registrable and not h.is_ip) or h.host == h.registrable or h.host.endswith("." + h.registrable)
    )


@pytest.mark.parametrize("raw", ["a..b.com", "0..a", "a...b.com", ".a.com", "https://reportfraud..ftc.gov/"])
def test_literal_empty_labels_keep_suffix_property(raw: str) -> None:
    # Browsers accept "a..b.com"; the registrable domain must stay a suffix of the host.
    h = parse(raw)
    assert h.host
    assert h.host == h.registrable or h.host.endswith("." + h.registrable)


@pytest.mark.parametrize(
    "raw",
    [
        "https://evil.example%5c%40reportfraud.ftc.gov",
        "https://a%2Fb.example/",
        "https://a%5Cb.example/",
        "https://a%20b.example/",
    ],
)
def test_percent_decoded_forbidden_characters(raw: str) -> None:
    h = parse(raw)
    assert h.host == ""
    assert "forbidden_in_host" in h.notes


def test_percent_decoded_dot_is_still_a_dot() -> None:
    assert parse("https://ftc.gov%2erefunds.example.com/").host == "ftc.gov.refunds.example.com"


@pytest.mark.parametrize(
    "raw",
    [
        "https://evil.example\\@reportfraud.ftc.gov",
        "https://evil.example\\/reportfraud.ftc.gov",
        "https://evil.example/\\reportfraud.ftc.gov",
        "https://evil.example\\%40reportfraud.ftc.gov",
        "https:/\\evil.example\\@reportfraud.ftc.gov",
        "https:\\\\evil.example\\@reportfraud.ftc.gov",
        "https:evil.example\\@reportfraud.ftc.gov",
        "http://evil.example\\@reportfraud.ftc.gov",
    ],
)
def test_backslash_variants_end_the_host(raw: str) -> None:
    h = parse(raw)
    assert h.host == "evil.example"
    assert "reportfraud.ftc.gov" in h.rest


@pytest.mark.parametrize("raw", ["-:\u00b2", "https://a.example:\u00b2/", "http://[2001:db8::1]:\u00b2/"])
def test_superscript_port_never_raises(raw: str) -> None:
    # str.isdigit() is true for U+00B2, but int() rejects it.
    h = parse(raw)
    assert h.port is None


def test_ascii_port_still_parsed() -> None:
    assert parse("https://a.example:8080/").port == 8080
    assert parse("http://[2001:db8::1]:8080/").port == 8080
