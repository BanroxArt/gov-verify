"""Rules for what a caller, texter or "agent" told the customer to do.

Each rule is one of the things the FTC says a real FTC employee or a
government agency will never do, with the FTC's sentence attached. The text
is whatever the customer or the agent at the desk typed: a summary of the
call, a pasted text message, a chat transcript.

A rule is ``high`` when the text also says the instruction came from someone
claiming to be with the government (an agency name, "agent", "officer",
"federal"); without that it is ``warn``, because "withdraw cash" on its own
is an ordinary sentence. A match preceded in the same sentence by a negation
("they never asked me to buy gift cards") is dropped and counted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .sources import Q, Quote


@dataclass(frozen=True)
class ScriptRule:
    id: str
    title: str
    patterns: tuple[re.Pattern[str], ...]
    quotes: tuple[Quote, ...]
    teller: str
    escalates: bool = True


def _p(*pats: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, re.I) for p in pats)


_NEAR = r"[^.?!\n]{0,60}"

RULES: tuple[ScriptRule, ...] = (
    ScriptRule(
        "GV-SCRIPT-PROTECT",
        "Told to move money to protect it",
        _p(
            rf"\b(move|moving|transfer\w*|wire|wiring|send|put|deposit)\b{_NEAR}"
            r"\b(protect\w*|safe ?keeping)\b",
            r"\b(safe|secure|protected|new|government|federal)[- ](holding |escrow )?account\b",
            r"\b(protect|safeguard|secure)\b (it|your|my|the|his|her|their) (money|savings|funds|account)",
        ),
        (Q["alert_protect"], Q["hub_never"], Q["hub_legit"]),
        "A real FTC employee will never say you have to protect your money by moving it. "
        "There is no safe account at the FTC or any other agency.",
    ),
    ScriptRule(
        "GV-SCRIPT-CASH",
        "Told to withdraw cash or hand cash to someone",
        _p(
            rf"\b(withdraw\w*|take out|took out|pull out|get out)\b{_NEAR}\bcash\b",
            rf"\bcash\b{_NEAR}"
            r"\b(courier|pick(ed)? ?up|hand(ed)? (it )?(over|to)|give (it )?to|driver|messenger)\b",
            r"\bcourier\b",
        ),
        (Q["alert_protect"], Q["hub_never"], Q["hub_legit"]),
        "A real FTC employee will never tell you to withdraw cash or give cash to someone, "
        "including a courier who comes to your home.",
    ),
    ScriptRule(
        "GV-SCRIPT-GOLD",
        "Told to buy gold or silver",
        _p(
            rf"\b(buy|bought|buying|purchase\w*)\b{_NEAR}\b(gold|silver|precious metals?)\b",
            r"\bgold (bars?|coins?|bullion)\b",
        ),
        (Q["hub_never"], Q["hub_legit"]),
        "The FTC will never tell you to buy gold and give it to someone.",
    ),
    ScriptRule(
        "GV-SCRIPT-GIFTCARD",
        "Told to pay with gift cards",
        _p(
            r"\bgift ?cards?\b",
            r"\b(apple|google play|itunes|steam|target|ebay|amazon|razer) (gift )?cards?\b",
        ),
        (Q["gov_giftcards"], Q["hub_payment"]),
        "No government agency will demand payment with gift cards.",
    ),
    ScriptRule(
        "GV-SCRIPT-CRYPTO",
        "Told to buy cryptocurrency or use a crypto ATM",
        _p(
            r"\b(bitcoin|btc|crypto\w*)\s*(atm|kiosk|machine)s?\b",
            rf"\b(buy|bought|deposit\w*|convert\w*|send|sent)\b{_NEAR}\b(bitcoin|btc|crypto\w*|usdt|tether)\b",
            rf"\bqr code\b{_NEAR}\b(wallet|bitcoin|crypto\w*)\b",
        ),
        (Q["crypto_atm"], Q["crypto_never"], Q["gov_giftcards"]),
        "No government agency will demand that you buy or pay with cryptocurrency, "
        "or send you to a crypto ATM.",
    ),
    ScriptRule(
        "GV-SCRIPT-BADGE",
        "Sent a photo of a badge or ID as proof of identity",
        _p(
            rf"\b(photo|picture|pic|image|screenshot|selfie|copy)\b{_NEAR}"
            r"\b(badge|employee id|id card|credentials?|photo id)\b",
            rf"\b(badge|employee id|id card|credentials?)\b{_NEAR}"
            r"\b(photo|picture|text\w*|sent|showed|whatsapp|email\w*)\b",
            r"\bbadge (number|no\.?|#)",
        ),
        (Q["photo_id"], Q["alert_badge"]),
        "A real FTC employee won't text you a photo of their ID to prove who they are. "
        "Anyone can copy a badge, a logo or a seal.",
    ),
    ScriptRule(
        "GV-SCRIPT-RECOVERY",
        "Offered to recover money lost to a scam",
        _p(
            rf"\b(recover\w*|get back|getting back|refund\w*|reimburse\w*|compensat\w*)\b{_NEAR}"
            r"\b(lost|scam\w*|money|funds|losses)\b",
            r"\b(recovery|refund) (agent|department|team|unit|division)\b",
        ),
        (Q["photo_recovery"],),
        "A real FTC employee won't offer to recover money you lost and then ask you to pay, "
        "move money, or share your financial information.",
    ),
    ScriptRule(
        "GV-SCRIPT-SECRET",
        "Told to keep it secret or stay on the phone",
        _p(
            r"\b(keep (it|this) (a )?secret|secret investigation|confidential investigation)\b",
            r"\b(don'?t|do not|not to|never) (tell|talk to|trust) (anyone|anybody|your|the|my|a)\b",
            r"\b(stay|stayed|remain) on the (phone|line|call)\b|\b(don'?t|do not|not to) hang up\b",
            r"\b(lie|lied) to (the |your )?(bank|teller|staff|branch)\b",
        ),
        (Q["hub_secret"],),
        "Being told to keep this secret, not to trust your bank, or to stay on the phone "
        "is how impostors keep people from checking.",
        escalates=False,
    ),
    ScriptRule(
        "GV-SCRIPT-MESSAGING",
        "Contacted by text or a messaging app",
        _p(r"\b(whatsapp|telegram|signal app|wechat|viber|text(ed)? me|sms|messaging app|messenger)\b"),
        (Q["photo_messaging"], Q["gov_contact"]),
        "A real FTC employee won't contact you by text message or an app like WhatsApp.",
        escalates=False,
    ),
    ScriptRule(
        "GV-SCRIPT-THREAT",
        "Threatened with arrest or a freeze, or promised a prize",
        _p(
            r"\b(arrest\w*|warrant|deport\w*|jail|prison|handcuff\w*)\b",
            r"\b(won|winner|prize|sweepstakes|lottery)\b",
            r"\b(frozen|freeze|suspend\w*|seiz\w*)\b",
        ),
        (Q["gov_threat"], Q["gov_info"]),
        "The FTC will never ask you for money, threaten to arrest you, or promise you a prize.",
        escalates=False,
    ),
)

BY_ID = {r.id: r for r in RULES}

GOV_CONTEXT = re.compile(
    r"\b(government|federal|agent|officer|police|sheriff|marshal|investigator|inspector"
    r"|department of|commission|bureau|administration|treasury|social security|homeland"
    r"|ftc|irs|fbi|ssa|cfpb|fdic|occ|dhs|doj|ic3)\b",
    re.I,
)
NEGATION = re.compile(r"\b(never|not|didn'?t|did not|no one|nobody|wasn'?t|won'?t|without)\b[^,;]*$", re.I)
_SENTENCE = re.compile(r"[^.?!\n]+[.?!]?")


def normalise(text: str) -> str:
    return (
        text.replace("\u2019", "'")
        .replace("\u2018", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u00a0", " ")
    )


@dataclass(frozen=True)
class ScriptHit:
    rule: ScriptRule
    excerpt: str
    context: bool


def scan(text: str) -> tuple[list[ScriptHit], int, bool]:
    """``(hits, negated_count, gov_context)`` for a block of text."""
    t = normalise(text)
    context = bool(GOV_CONTEXT.search(t))
    hits: list[ScriptHit] = []
    negated = 0
    for rule in RULES:
        found = None
        for sent in _SENTENCE.finditer(t):
            s = sent.group(0)
            for pat in rule.patterns:
                m = pat.search(s)
                if not m:
                    continue
                if NEGATION.search(s[: m.start()]) and not m.group(0).lower().startswith(
                    ("not", "don", "do not", "never")
                ):
                    negated += 1
                    continue
                found = " ".join(s.split())[:160]
                break
            if found:
                break
        if found:
            hits.append(ScriptHit(rule, found, context))
    return hits, negated, context
