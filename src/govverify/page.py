"""Facts from a saved page: who it claims to be and what its forms ask for.

Only the saved HTML is read. Nothing on the page is fetched or followed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

# The U.S. Web Design System banner that federal sites carry. A non-.gov page
# showing it is claiming to be a U.S. government site.
BANNER = (
    re.compile(r"(?i)an\s+official\s+website\s+of\s+the\s+united\s+states\s+government"),
    re.compile(r"(?i)official\s+websites\s+use\s+\.gov"),
)
SEAL = re.compile(r"(?i)\bseal\b|\blogo\b|\bbadge\b|\bemblem\b")

# What a form field asks for. Matched against the field's name, id,
# placeholder, aria-label, autocomplete and its <label> text.
FIELD_KINDS: dict[str, re.Pattern[str]] = {
    "ssn": re.compile(r"(?i)\bssn\b|social[\s_-]*security|\bss[\s_-]*(no|num|number)\b|ssn\d|_ssn|ssn_"),
    "passport": re.compile(r"(?i)passport"),
    "drivers_license": re.compile(
        r"(?i)driver'?s?[\s_-]*licen[cs]e|\bdl[\s_-]*(no|num|number|#)|\bdl\b|licen[cs]e[\s_-]*(no|num|number)"
    ),
    "bank_login": re.compile(
        r"(?i)online[\s_-]*banking|bank[\s_-]*(user(name)?|login|password|pin|id)"
        r"|routing[\s_-]*(no|num|number)|account[\s_-]*(no|num|number)|\baba\b"
    ),
    "card": re.compile(r"(?i)card[\s_-]*(no|num|number)|\bcvv\b|\bcvc\b|cc[\s_-]*num|expir"),
}


@dataclass
class PageFacts:
    title: str = ""
    headings: list[str] = field(default_factory=list)
    img_alts: list[str] = field(default_factory=list)
    text: str = ""
    banner: list[str] = field(default_factory=list)
    form_fields: dict[str, list[str]] = field(default_factory=dict)
    password_fields: int = 0
    form_actions: list[str] = field(default_factory=list)
    forms: int = 0

    @property
    def asks_for(self) -> list[str]:
        return sorted(self.form_fields)

    def to_json(self) -> dict[str, object]:
        return {
            "title": self.title,
            "headings": self.headings[:5],
            "banner": self.banner,
            "forms": self.forms,
            "asks_for": self.asks_for,
            "password_fields": self.password_fields,
            "form_actions": self.form_actions,
        }


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.facts = PageFacts()
        self._skip = 0
        self._in_title = False
        self._in_h = False
        self._in_label = False
        self._label_for = ""
        self._label_text: list[str] = []
        self._labels: dict[str, str] = {}
        self._fields: list[tuple[str, str]] = []  # (id, descriptor)
        self._text: list[str] = []
        self._h: list[str] = []
        self._title: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "style", "template", "noscript"):
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag in ("h1", "h2"):
            self._in_h = True
            self._h = []
        elif tag == "img":
            alt = " ".join(x for x in (a.get("alt", ""), a.get("title", "")) if x)
            if alt:
                self.facts.img_alts.append(alt)
        elif tag == "form":
            self.facts.forms += 1
            if a.get("action"):
                self.facts.form_actions.append(a["action"])
        elif tag == "label":
            self._in_label = True
            self._label_for = a.get("for", "")
            self._label_text = []
        elif tag in ("input", "select", "textarea"):
            if a.get("type", "").lower() in ("hidden", "submit", "button", "image", "reset"):
                return
            if a.get("type", "").lower() == "password":
                self.facts.password_fields += 1
            desc = " ".join(
                a.get(k, "") for k in ("name", "id", "placeholder", "aria-label", "autocomplete", "title")
            )
            if self._in_label:
                desc += " " + " ".join(self._label_text)
            self._fields.append((a.get("id", ""), desc))

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "template", "noscript"):
            self._skip = max(0, self._skip - 1)
        elif tag == "title":
            self._in_title = False
        elif tag in ("h1", "h2"):
            self._in_h = False
            h = " ".join(" ".join(self._h).split())
            if h:
                self.facts.headings.append(h)
        elif tag == "label":
            self._in_label = False
            if self._label_for:
                self._labels[self._label_for] = " ".join(self._label_text)

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        if self._in_title:
            self._title.append(data)
            return
        self._text.append(data)
        if self._in_h:
            self._h.append(data)
        if self._in_label:
            self._label_text.append(data)

    def finish(self) -> PageFacts:
        f = self.facts
        f.title = " ".join(" ".join(self._title).split())
        f.text = " ".join(" ".join(self._text).split())
        f.banner = [m.group(0) for p in BANNER for m in [p.search(f.text + " " + f.title)] if m]
        for fid, desc in self._fields:
            full = desc + " " + self._labels.get(fid, "") if fid else desc
            for kind, pat in FIELD_KINDS.items():
                if pat.search(full):
                    f.form_fields.setdefault(kind, []).append(" ".join(full.split())[:80])
        if f.password_fields and "bank_login" not in f.form_fields and re.search(r"(?i)\bbank", f.text):
            f.form_fields["bank_login"] = ["password field on a page that mentions a bank"]
        return f


def extract(html: str) -> PageFacts:
    p = _Parser()
    try:
        p.feed(html)
        p.close()
    except (AssertionError, ValueError):
        pass
    return p.finish()


def brand_spots(f: PageFacts) -> list[str]:
    """Places where a page names who it is: title, top headings, image alt text."""
    return [f.title, *f.headings[:3], *[a for a in f.img_alts if SEAL.search(a) or len(a) < 80]]
