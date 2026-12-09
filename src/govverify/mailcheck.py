"""From and Reply-To headers, and what the Authentication-Results header says.

A From address on a .gov domain is easy to forge. Only a DMARC pass for that
domain, recorded by the receiving mail system, says the domain sent it, so a
.gov From without one is ``unverified``, never ``consistent``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from email.utils import getaddresses

_DMARC = re.compile(r"(?i)\bdmarc\s*=\s*(\w+)(?:[^;]*?\bheader\.from\s*=\s*([^\s;()]+))?")


@dataclass(frozen=True)
class Address:
    display: str
    address: str

    @property
    def domain(self) -> str:
        return self.address.rpartition("@")[2].lower().rstrip(".") if "@" in self.address else ""


def parse_address(raw: str) -> Address | None:
    if not raw or not raw.strip():
        return None
    pairs = getaddresses([raw])
    if not pairs:
        return None
    display, addr = pairs[0]
    if not addr and "@" not in raw:
        return None
    return Address(display.strip().strip('"'), addr.strip())


@dataclass(frozen=True)
class Dmarc:
    result: str
    header_from: str


def parse_auth_results(raw: str) -> list[Dmarc]:
    return [
        Dmarc(m.group(1).lower(), (m.group(2) or "").lower().rstrip(".")) for m in _DMARC.finditer(raw or "")
    ]
