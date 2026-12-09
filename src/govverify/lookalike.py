"""Non-.gov hostnames dressed up as a .gov domain or a federal reporting portal.

Three tests, from most to least specific:

``gov-inside``
    A listed .gov domain appears as labels inside another registrable
    domain: ``ftc.gov.example.online``, ``reportfraud.ftc.gov-help.example``.
``concatenated``
    A listed .gov domain or portal host written as one label, with or without
    hyphens: ``ftc-gov.us``, ``reportfraudftc.com``, ``myssagov.example``.
    Matches start at a label or hyphen boundary (after an optional filler such
    as "my" or "secure") and end at one or at a filler, so ``thaigovernment``
    does not read as ``ai.gov`` and ``cagovernment`` not as ``ca.gov``.
``portal-word`` / ``short-name``
    A distinctive portal word from the reviewed list (``reportfraud``,
    ``identitytheft``) is contained in a label or, for words of ten letters
    or more, is within one edit (two from fourteen letters); or an agency
    short name (``ftc``, ``irs``) is a whole hyphen-separated token, or sits
    next to a filler word (``ftcrefund``).

The first two use every domain in the loaded registry, so they cover all
federal domains with no list to maintain. The last uses only the reviewed
list, because registry labels include ordinary words ("energy", "data")
that would flag honest sites.

Labels are compared after folding: NFKD with accents dropped, and Cyrillic,
Greek and digit look-alikes mapped to Latin letters.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from .agencies import Agency
from .hosts import Host

_FOLD = str.maketrans(
    {
        "0": "o", "1": "l", "3": "e", "5": "s", "7": "t",
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
        "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
        "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u0261": "g",
        "\u03bf": "o", "\u03b1": "a", "\u03c1": "p", "\u03b9": "i", "\u03ba": "k",
        "\u03bd": "v", "\u03c4": "t", "\u0131": "i", "\u0269": "i",
    }
)  # fmt: skip

# Words scam hosts put before or after an agency name.
FILLERS = frozenset(
    {
        "my", "the", "www", "secure", "official", "online", "portal", "report", "reports",
        "refund", "refunds", "claim", "claims", "help", "support", "service", "services",
        "agent", "agents", "recovery", "recover", "complaint", "complaints", "fraud", "case",
        "cases", "verify", "verification", "center", "centre", "desk", "dept", "gov", "usa",
        "us", "file", "form", "login", "account", "protect", "protection", "alert", "alerts",
    }
)  # fmt: skip


def fold(label: str) -> str:
    s = unicodedata.normalize("NFKD", label.lower())
    s = "".join(c for c in s if not unicodedata.combining(c))
    return s.translate(_FOLD)


def damerau(a: str, b: str, limit: int) -> int:
    """Optimal string alignment distance, or ``limit + 1`` once over the limit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    if a == b:
        return 0
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        best = cur[0]
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                v = min(v, prev2[j - 2] + 1)
            cur[j] = v
            best = min(best, v)
        if best > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1] if prev[-1] <= limit else limit + 1


_ORDER = {"gov-inside": 0, "confusable-gov": 1, "concatenated": 2, "portal-word": 3, "gov-label-inside": 4}


def edit_limit(n: int) -> int:
    # Short portal words sit one edit away from ordinary words ("treasure"), so
    # only long ones get a typo allowance.
    return 0 if n < 10 else 1 if n < 14 else 2


@dataclass(frozen=True)
class Hit:
    how: str
    seed: str
    agency: str
    strong: bool
    distance: int = 0

    def to_json(self) -> dict[str, object]:
        return {
            "how": self.how,
            "seed": self.seed,
            "agency": self.agency,
            "strong": self.strong,
            "distance": self.distance,
        }


class SeedIndex:
    def __init__(self, gov_domains: set[str], agencies: list[Agency]) -> None:
        self.agencies = agencies
        self.gov = set(gov_domains)
        self.portal_hosts: dict[str, str] = {}
        for a in agencies:
            for h in a.hosts:
                self.gov.add(".".join(h.split(".")[-2:]))
                self.portal_hosts[h] = a.key
        self.owner = {".".join(h.split(".")[-2:]): k for h, k in self.portal_hosts.items()}
        # Concatenated forms -> the domain or host they spell.
        self.concat: dict[str, str] = {}
        for d in self.gov:
            label = d[: -len(".gov")]
            if len(label) >= 2 and "." not in label:
                self.concat.setdefault(label.replace("-", "") + "gov", d)
        for h in self.portal_hosts:
            parts = h.split(".")
            if len(parts) > 2:
                joined = "".join(parts[:-1]).replace("-", "")
                self.concat.setdefault(joined, h)
                self.concat.setdefault(joined + "gov", h)
        self.concat_lens = sorted({len(k) for k in self.concat if len(k) >= 5}, reverse=True)
        self.short = {s: a.key for a in agencies for s in a.short}
        self.words = {w: a.key for a in agencies for w in a.labels}

    def _agency_of(self, domain_or_host: str) -> str:
        if domain_or_host in self.portal_hosts:
            return self.portal_hosts[domain_or_host]
        return self.owner.get(".".join(domain_or_host.split(".")[-2:]), "")

    def check(self, host: Host) -> list[Hit]:
        if not host.host or host.is_ip:
            return []
        labels = [fold(x) for x in host.labels]
        # A .gov host that is itself listed is the registry's business, not ours.
        if host.is_gov and host.registrable in self.gov:
            return []
        n_suffix = len(host.suffix.split(".")) if host.suffix else 0
        hits: list[Hit] = []
        hits += self._gov_inside(labels, host)
        own = labels[: len(labels) - n_suffix] if n_suffix else labels
        hits += self._concatenated(own)
        hits += self._words(own)
        best: dict[str, Hit] = {}
        for h in hits:
            if h.seed not in best or (h.strong and not best[h.seed].strong):
                best[h.seed] = h
        return sorted(best.values(), key=lambda h: (not h.strong, _ORDER.get(h.how, 9)))

    def _gov_inside(self, labels: list[str], host: Host) -> list[Hit]:
        out: list[Hit] = []
        for i in range(len(labels) - 1):
            if labels[i + 1] != "gov":
                continue
            is_tld = i + 1 == len(labels) - 1
            if is_tld and host.is_gov:
                # Only a confusable .gov (folded) or an unlisted .gov reaches here.
                if labels[i] + ".gov" in self.gov and host.registrable != labels[i] + ".gov":
                    d = labels[i] + ".gov"
                    out.append(Hit("confusable-gov", d, self._agency_of(d), True))
                continue
            for j in range(i + 1):
                cand = ".".join(labels[j : i + 2])
                if cand in self.portal_hosts or cand in self.gov:
                    out.append(Hit("gov-inside" if not is_tld else "confusable-gov", cand,
                                   self._agency_of(cand), True))  # fmt: skip
                    break
            else:
                out.append(Hit("gov-label-inside", labels[i] + ".gov", "", False))
        return out

    def _concatenated(self, labels: list[str]) -> list[Hit]:
        out: list[Hit] = []
        for label in labels:
            pieces = [p for p in label.split("-") if p]
            for k in range(len(pieces)):
                rest = "".join(pieces[k:])
                # Offsets in ``rest`` where a hyphen stood.
                cuts = {0}
                pos = 0
                for p in pieces[k:]:
                    pos += len(p)
                    cuts.add(pos)
                starts = [0] + [len(f) for f in FILLERS if rest.startswith(f) and len(rest) > len(f)]
                for st in starts:
                    s = rest[st:]
                    for n in self.concat_lens:
                        if n > len(s) or s[:n] not in self.concat:
                            continue
                        # The match has to end where the label or a hyphen does, or
                        # run into a filler word: "ftcgovrefund", not "cagovernment".
                        tail = s[n:]
                        if st + n in cuts or any(tail.startswith(f) for f in FILLERS):
                            seed = self.concat[s[:n]]
                            out.append(Hit("concatenated", seed, self._agency_of(seed), True))
                            break
        return out

    def _words(self, labels: list[str]) -> list[Hit]:
        out: list[Hit] = []
        for label in labels:
            pieces = [p for p in label.split("-") if p]
            joined = "".join(pieces)
            tokens = set(pieces) | {joined}
            for t in list(tokens):
                for f in FILLERS:
                    if t.startswith(f) and len(t) > len(f):
                        tokens.add(t[len(f) :])
                    if t.endswith(f) and len(t) > len(f):
                        tokens.add(t[: -len(f)])
            for word, key in self.words.items():
                if word in joined:
                    out.append(Hit("portal-word", word, key, True))
                    continue
                lim = edit_limit(len(word))
                best = min((damerau(t, word, lim) for t in tokens), default=lim + 1)
                if 0 < best <= lim:
                    out.append(Hit("portal-word", word, key, True, best))
            for s, key in self.short.items():
                if s in tokens:
                    out.append(Hit("short-name", s, key, False))
        return out
