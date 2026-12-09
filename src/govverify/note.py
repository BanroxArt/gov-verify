"""The note a teller or support agent reads to the customer.

Short sentences for reading aloud, no rule codes. Some lines follow an FTC sentence
closely; others are written for the desk. Sources are not named in the note.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .script import BY_ID
from .sources import REPORT_CHANNEL

if TYPE_CHECKING:
    from .agencies import Agency
    from .verify import Finding

_TELLER = {
    "GV-LOOKALIKE": "{subject} is not a government address. Real FTC websites always end in .gov, "
    "and that includes ReportFraud.ftc.gov.",
    "GV-NOT-GOV": "The address {subject} does not end in .gov, "
    "so it is not a federal agency's site or email.",
    "GV-HOST-USERINFO": "That link is written to look like a government address, "
    "but it opens a different site.",
    "GV-HOST-BACKSLASH": "That link is written to look like a government address, "
    "but it opens a different site. A backslash in a web address ends the site name.",
    "GV-BRAND-OFFGOV": "The page uses an agency's name or seal, but it is not on a .gov address. "
    "Scammers copy the FTC's name, logo and design.",
    "GV-FORM-OFFGOV": "Do not enter your Social Security number, ID or bank details on that page.",
    "GV-EMAIL-OFFGOV": "The email says it is from a government agency, "
    "but it was not sent from a .gov address.",
    "GV-EMAIL-REPLYTO": "Replies to that email go to a different address than the one it came from.",
}


def intervention(disposition: str, findings: list[Finding], agencies: list[Agency]) -> str:
    if disposition == "consistent":
        return ""
    lines: list[str] = []
    said: set[str] = set()
    for f in findings:
        if f.severity == "info" or f.rule in said:
            continue
        if f.rule in BY_ID:
            lines.append(BY_ID[f.rule].teller)
        elif f.rule in _TELLER:
            subj = str(f.evidence.get("registrable") or f.subject.split(": ", 1)[-1])
            lines.append(_TELLER[f.rule].format(subject=subj))
        else:
            continue
        said.add(f.rule)
    if not lines and disposition != "impostor_likely":
        return ""
    who = ", ".join(("the " + a.display) if a.names else a.display for a in agencies) or "a government agency"
    head = (
        f"Before any money moves: the person who said they were with {who} may not be. "
        "What we found, and what the FTC says:"
    )
    tail = [
        "A copied logo, a seal or a photo of a badge does not show who runs a website or who is on "
        "the phone. Anyone can copy them.",
        f"To report it, type {REPORT_CHANNEL} into your browser yourself. Do not use a link or number "
        "the caller gave you.",
        "If money already went out, ask the bank, wire service or app you used to cancel or reverse it "
        "as soon as you can.",
    ]
    return "\n".join([head, *(f"- {x}" for x in lines + tail)])
