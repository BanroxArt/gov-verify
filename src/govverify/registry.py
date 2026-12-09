"""The CISA .gov registry CSVs (``current-federal.csv``, ``current-full.csv``).

Columns: Domain name, Domain type, Organization name, Suborganization name,
City, State, Security contact email. The last column is never read or kept:
this tool has no use for it and it should not end up in case files.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from pathlib import Path

REQUIRED = ("Domain name", "Domain type", "Organization name")
KEPT = ("Domain type", "Organization name", "Suborganization name", "City", "State")


@dataclass(frozen=True)
class GovDomain:
    domain: str
    type: str
    org: str
    suborg: str
    city: str
    state: str

    @property
    def federal(self) -> bool:
        return self.type.startswith("Federal")

    def to_json(self) -> dict[str, str]:
        return {
            "domain": self.domain,
            "type": self.type,
            "organization": self.org,
            "suborganization": self.suborg,
            "city": self.city,
            "state": self.state,
        }


class Registry:
    def __init__(self, domains: dict[str, GovDomain], labels: list[str]) -> None:
        self.domains = domains
        self.labels = labels

    def __contains__(self, domain: str) -> bool:
        return domain in self.domains

    def __len__(self) -> int:
        return len(self.domains)

    def get(self, domain: str) -> GovDomain | None:
        return self.domains.get(domain)

    @property
    def federal_only(self) -> bool:
        return bool(self.domains) and all(d.federal for d in self.domains.values())

    @classmethod
    def parse(cls, text: str, label: str = "") -> Registry:
        reader = csv.DictReader(io.StringIO(text))
        fields = [f.strip() for f in reader.fieldnames or []]
        missing = [c for c in REQUIRED if c not in fields]
        if missing:
            raise ValueError(f"{label or 'registry'}: not a dotgov CSV, missing {', '.join(missing)}")
        out: dict[str, GovDomain] = {}
        for row in reader:
            row = {(k or "").strip(): (v or "").strip() for k, v in row.items()}
            name = row.get("Domain name", "").lower().rstrip(".")
            if not name.endswith(".gov"):
                continue
            out[name] = GovDomain(name, *(row.get(k, "") for k in KEPT))
        return cls(out, [label] if label else [])

    @classmethod
    def load(cls, path: Path) -> Registry:
        return cls.parse(path.read_text(encoding="utf-8-sig"), path.name)

    @classmethod
    def merge(cls, regs: list[Registry]) -> Registry:
        out: dict[str, GovDomain] = {}
        labels: list[str] = []
        for r in regs:
            out.update(r.domains)
            labels += r.labels
        return cls(out, labels)
