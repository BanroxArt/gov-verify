"""The reviewed agency list in ``data/agencies.toml`` and name matching."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from importlib import resources
from pathlib import Path


@dataclass(frozen=True)
class Agency:
    key: str
    names: tuple[str, ...]
    short: tuple[str, ...]
    labels: tuple[str, ...]
    hosts: tuple[str, ...]
    orgs: tuple[str, ...]
    report: str = ""

    @property
    def display(self) -> str:
        return self.names[0] if self.names else self.hosts[0]

    @property
    def registrables(self) -> frozenset[str]:
        return frozenset(".".join(h.split(".")[-2:]) for h in self.hosts)


def load(path: Path | None = None) -> list[Agency]:
    if path is None:
        text = resources.files("govverify").joinpath("data/agencies.toml").read_text(encoding="utf-8")
    else:
        text = path.read_text(encoding="utf-8")
    out = []
    for row in tomllib.loads(text).get("agency", []):
        out.append(
            Agency(
                key=str(row["key"]),
                names=tuple(row.get("names", [])),
                short=tuple(s.lower() for s in row.get("short", [])),
                labels=tuple(s.lower() for s in row.get("labels", [])),
                hosts=tuple(h.lower() for h in row.get("hosts", [])),
                orgs=tuple(row.get("orgs", [])),
                report=str(row.get("report", "")),
            )
        )
    return out


def _word(s: str) -> str:
    return r"(?<![\w.])" + re.escape(s).replace(r"\ ", r"\s+") + r"(?![\w])"


class AgencyMatcher:
    """Finds agency mentions in free text, display names and page text."""

    def __init__(self, agencies: list[Agency]) -> None:
        self.agencies = agencies
        self._full: list[tuple[re.Pattern[str], Agency]] = []
        self._short: list[tuple[re.Pattern[str], Agency]] = []
        for a in agencies:
            for n in a.names:
                self._full.append((re.compile(_word(n), re.I), a))
            for s in a.short:
                # Short names count only in capitals ("FTC", "IRS"), so "sec" in
                # "a sec" or "irs" inside a word never matches.
                self._short.append((re.compile(_word(s.upper())), a))

    def find(self, text: str, short: bool = True) -> list[Agency]:
        seen: dict[str, Agency] = {}
        for pat, a in self._full + (self._short if short else []):
            if pat.search(text):
                seen.setdefault(a.key, a)
        return list(seen.values())

    def by_key(self, key: str) -> Agency | None:
        k = key.strip().lower()
        for a in self.agencies:
            if k in (a.key, *a.short) or k in (n.lower() for n in a.names):
                return a
        return None
