from __future__ import annotations

import pytest

from govverify import script
from govverify.sources import Q


def ids(text: str) -> set[str]:
    return {h.rule.id for h in script.scan(text)[0]}


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("The agent said to transfer my savings to protect them.", "GV-SCRIPT-PROTECT"),
        ("He wants the money moved to a safe account.", "GV-SCRIPT-PROTECT"),
        ("Told to take out $9,000 in cash today.", "GV-SCRIPT-CASH"),
        ("A courier will come to collect it.", "GV-SCRIPT-CASH"),
        ("She was told to buy gold and keep it ready.", "GV-SCRIPT-GOLD"),
        ("Pay the fee with Apple gift cards.", "GV-SCRIPT-GIFTCARD"),
        ("Go to the bitcoin ATM at the gas station.", "GV-SCRIPT-CRYPTO"),
        ("Scan the QR code to send to the wallet.", "GV-SCRIPT-CRYPTO"),
        ("He sent a photo of his badge.", "GV-SCRIPT-BADGE"),
        ("His badge number is 4471.", "GV-SCRIPT-BADGE"),
        ("The FTC recovery department can get back the money you lost.", "GV-SCRIPT-RECOVERY"),
        ("Do not tell your bank about this.", "GV-SCRIPT-SECRET"),
        ("Stay on the line while you drive to the branch.", "GV-SCRIPT-SECRET"),
        ("He contacted me on WhatsApp.", "GV-SCRIPT-MESSAGING"),
        ("There is a warrant for your arrest.", "GV-SCRIPT-THREAT"),
    ],
)
def test_rule_fires(text: str, rule: str) -> None:
    assert rule in ids(text)


def test_negation_skips() -> None:
    hits, negated, _ = script.scan("They never asked me to buy gift cards.")
    assert not hits
    assert negated == 1


def test_curly_quotes_normalised() -> None:
    assert "GV-SCRIPT-SECRET" in ids("He said \u201cdon\u2019t tell anyone.\u201d")


def test_context() -> None:
    assert script.scan("The FTC agent said withdraw cash.")[2]
    assert not script.scan("I want to withdraw cash for a car.")[2]
    assert not script.scan("Wait a sec, I need to withdraw cash.")[2]


def test_every_rule_carries_an_ftc_quote() -> None:
    for r in script.RULES:
        assert r.quotes
        assert all(q in Q.values() for q in r.quotes)
        assert r.teller.endswith(".")


def test_rule_ids_unique() -> None:
    assert len({r.id for r in script.RULES}) == len(script.RULES)
