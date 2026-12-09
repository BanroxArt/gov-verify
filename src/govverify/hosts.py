"""Host parsing the way a browser does it, and the registrable domain.

The parse follows the parts of the WHATWG URL rules that scam links lean on:
tabs and newlines are dropped, a backslash ends the host for http(s), the
last ``@`` in the authority separates user info from the host, the host is
percent-decoded, NFKC-mapped and lower-cased, ideographic full stops count as
dots, and a trailing dot is dropped. Labels are kept in both forms, ASCII
(punycode) and Unicode, so registry lookups use one and confusable checks
the other.

Registrable domain: ``.gov`` is a single-label suffix with no registrations
below second level, so for ``.gov`` it is always the last two labels. For any
other suffix the module uses a short built-in list of multi-label suffixes, or
the full Public Suffix List when the caller loads ``public_suffix_list.dat``
with :class:`SuffixList`. Nothing large is vendored.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

# Multi-label public suffixes common in scam and lookalike domains. Anything not
# listed is a one-label suffix unless a Public Suffix List file is loaded.
BUILTIN_MULTI = frozenset(
    {
        "co.uk", "org.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "com.ng",
        "com.br", "com.mx", "com.ar", "com.co", "com.sg", "com.hk", "com.my", "com.ph",
        "com.tr", "com.cn", "co.za", "co.in", "co.jp", "co.kr", "com.pk", "com.vn",
        "com.ua", "co.ke", "com.eg", "com.sa", "us.com", "us.org",
    }
)  # fmt: skip

_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
# Characters that NFKC compatibility-maps to a string containing "." but that
# UTS #46 lists as disallowed: the dot leaders U+2024..U+2026, U+FE19 and
# U+FE30, small full stop U+FE52, the digit-full-stop forms U+2488..U+249B and
# U+1F100, and the square abbreviations U+33C2, U+33C7 and U+33D8. Browsers
# refuse a host with one of these. Mapping them with NFKC would invent label
# separators (U+2025, two-dot leader, becomes ".."), so such a host is
# reported as unreadable instead. The three full stops in _DOTS are mapped by
# UTS #46 and stay.
_COMPAT_DOTS = frozenset(
    chr(c)
    for c in (*range(0x2024, 0x2027), *range(0x2488, 0x249C), 0x33C2, 0x33C7, 0x33D8,
              0xFE19, 0xFE30, 0xFE52, 0x1F100)
)  # fmt: skip
# Forbidden domain code points (WHATWG URL Standard). A host that contains one,
# literally or through percent-decoding ("%5C", "%40", "%2F"), is not a host a
# browser will open.
_FORBIDDEN_HOST = frozenset(
    [chr(c) for c in range(0x21)]
    + [chr(0x7F), "#", "%", "/", ":", "<", ">", "?", "@", "[", "\\", "]", "^", "|"]
)
_SPECIAL = ("http", "https", "ws", "wss", "ftp")
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_NUMERIC_LAST = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")


class SuffixList:
    """Public Suffix List rules read from a ``public_suffix_list.dat`` file."""

    def __init__(self, rules: set[str], wildcards: set[str], exceptions: set[str]) -> None:
        self.rules = rules
        self.wildcards = wildcards
        self.exceptions = exceptions

    @classmethod
    def parse(cls, text: str) -> SuffixList:
        rules: set[str] = set()
        wild: set[str] = set()
        exc: set[str] = set()
        for raw in text.splitlines():
            line = raw.strip().split()[0] if raw.strip() else ""
            if not line or line.startswith("//"):
                continue
            line = _ascii_host(line.lower())
            if line.startswith("!"):
                exc.add(line[1:])
            elif line.startswith("*."):
                wild.add(line[2:])
            else:
                rules.add(line)
        return cls(rules, wild, exc)

    @classmethod
    def load(cls, path: Path) -> SuffixList:
        return cls.parse(path.read_text(encoding="utf-8"))

    def suffix_len(self, labels: list[str]) -> int:
        """Number of labels in the public suffix of ``labels``."""
        best = 1
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            n = len(labels) - i
            if cand in self.exceptions:
                return n - 1
            if cand in self.rules:
                best = max(best, n)
            rest = ".".join(labels[i + 1 :])
            if i + 1 < len(labels) and rest in self.wildcards:
                best = max(best, n)
        return best


def _ascii_host(host: str) -> str:
    out = []
    for label in host.split("."):
        if label and not label.isascii():
            with contextlib.suppress(UnicodeError):
                label = label.encode("idna").decode("ascii")
        out.append(label)
    return ".".join(out)


def _unicode_label(label: str) -> tuple[str, bool]:
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna"), True
        except UnicodeError:
            return label, False
    return label, True


def label_scripts(label: str) -> frozenset[str]:
    """Unicode scripts of the letters in a label, from character names."""
    out = set()
    for ch in label:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            out.add(name.split(" ")[0] if name else "UNKNOWN")
    return frozenset(out)


@dataclass(frozen=True)
class Host:
    """One parsed host. ``host`` is ASCII; ``unicode`` is for people and folding."""

    raw: str
    host: str
    unicode: str
    registrable: str
    suffix: str
    userinfo: str = ""
    port: int | None = None
    is_ip: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)
    # Path and query as a browser reads them ("\" counted as "/"), "" for a bare host.
    rest: str = ""

    @property
    def labels(self) -> list[str]:
        return [x for x in self.unicode.split(".") if x]

    @property
    def is_gov(self) -> bool:
        return self.suffix == "gov"

    @property
    def mixed_script_labels(self) -> list[str]:
        return [lab for lab in self.labels if len(label_scripts(lab)) > 1]

    def to_json(self) -> dict[str, object]:
        return {
            "input": self.raw,
            "host": self.host,
            "unicode": self.unicode,
            "registrable": self.registrable,
            "suffix": self.suffix,
            "userinfo": self.userinfo,
            "port": self.port,
            "is_ip": self.is_ip,
            "notes": list(self.notes),
            "rest": self.rest,
        }


def refang(s: str) -> tuple[str, bool]:
    """Undo common defanging (``hxxps``, ``[.]``, ``(dot)``) used in case notes."""
    out = re.sub(r"(?i)^hxxp", "http", s)
    out = re.sub(r"(?i)\[\s*(\.|dot)\s*\]|\(\s*(\.|dot)\s*\)|\{\s*\.\s*\}", ".", out)
    out = out.replace("[:]", ":").replace("[://]", "://")
    return out, out != s


def _ascii_digits(s: str) -> bool:
    """True for a non-empty run of ASCII digits. ``str.isdigit`` also accepts "\u00b2"."""
    return bool(s) and s.isascii() and s.isdigit()


def _label_start(labels: list[str], k: int) -> int:
    """Index of the label ``k`` places from the end, moved left over empty labels.

    If the label right before the cut is empty, the piece after the cut starts
    with ".", and ``host.endswith("." + piece)`` is false.
    """
    i = max(len(labels) - k, 0)
    while i > 0 and labels[i] == "":
        i -= 1
    return i


def registrable_of(host: str, psl: SuffixList | None = None) -> tuple[str, str]:
    """``(registrable, suffix)`` for an ASCII host.

    Empty labels stay in, so both results are suffixes of ``host`` on a label
    boundary. Browsers accept a host such as ``a..b.com``; IDNA rejects it.
    The public suffix length is counted over the non-empty labels.
    """
    labels = host.split(".")
    if not any(labels):
        return "", ""
    if labels[-1] == "gov":
        return ".".join(labels[_label_start(labels, 2) :]), "gov"
    named = [x for x in labels if x]
    if psl is not None:
        n = psl.suffix_len(named)
    else:
        n = 2 if len(named) >= 2 and ".".join(named[-2:]) in BUILTIN_MULTI else 1
    seen = 0
    k = 0
    for x in reversed(labels):
        k += 1
        if x:
            seen += 1
            if seen == n:
                break
    si = _label_start(labels, k)
    suffix = ".".join(labels[si:])
    if not any(labels[:si]):
        return ".".join(labels), suffix
    return ".".join(labels[_label_start(labels, k + 1) :]), suffix


def parse(raw: str, psl: SuffixList | None = None) -> Host:
    """Parse a URL, a bare host, or an email domain into a :class:`Host`.

    Never raises on odd input; a host that cannot be read comes back empty
    with a note saying why.
    """
    notes: list[str] = []
    s = "".join(ch for ch in raw if ch not in "\t\n\r").strip(" \x00\x0b\x0c")
    s, defanged = refang(s)
    if defanged:
        notes.append("defanged")
    m = _SCHEME.match(s)
    scheme = m.group(1).lower() if m else ""
    if m and scheme in _SPECIAL:
        # Special schemes: the authority starts after the colon and any run of
        # "/" and "\". "https:evil.example", "https:/\evil.example" and
        # "https:\\evil.example" all open evil.example in a browser.
        rest = s[m.end() :].lstrip("/\\")
        if "\\" in rest:
            # Browsers treat "\" like "/" in http(s) URLs; Python's urlsplit does not.
            rest = rest.replace("\\", "/")
            notes.append("backslash_as_slash")
        s = scheme + "://" + rest
    elif not m or "://" not in s[: m.end() + 3]:
        # No scheme, or "mailto:"-like. Treat what is left as an authority.
        s = "http://" + (s[m.end() :] if m and scheme == "mailto" else s).lstrip("/")
        scheme = "http"
    url_rest = ""
    try:
        parts = urlsplit(s)
        netloc = parts.netloc
        if "://" in s:
            url_rest = parts.path
            if parts.query:
                url_rest += "?" + parts.query
            if parts.fragment:
                url_rest += "#" + parts.fragment
    except ValueError:
        netloc = ""
    userinfo, at, hostport = netloc.rpartition("@")
    if not at:
        userinfo, hostport = "", netloc
    if userinfo:
        notes.append("userinfo")
    port: int | None = None
    if hostport.startswith("["):
        hostpart, closed, after = hostport[1:].partition("]")
        if not closed or (after and not (after.startswith(":") and _ascii_digits(after[1:]))):
            # "[...]" not closed, or junk after it: not an IP literal a browser accepts.
            notes.append("bad_ip_literal")
            return Host(raw, "", "", "", "", userinfo, None, False, tuple(notes), url_rest)
        if after.startswith(":"):
            port = int(after[1:])
    else:
        hostpart, colon, p = hostport.rpartition(":")
        if not colon:
            hostpart = hostport
        elif _ascii_digits(p):
            port = int(p)
        elif p:
            hostpart = hostport
    try:
        hostpart = unquote(hostpart, errors="strict")
    except UnicodeDecodeError:
        notes.append("bad_percent_encoding")
    if _COMPAT_DOTS.intersection(hostpart):
        # Compatibility characters that would turn into "." or ".." under NFKC.
        notes.append("disallowed_dot")
        return Host(raw, "", "", "", "", userinfo, port, False, tuple(notes), url_rest)
    host = unicodedata.normalize("NFKC", hostpart).translate(_DOTS).casefold()
    if not hostport.startswith("[") and _FORBIDDEN_HOST.intersection(host):
        notes.append("forbidden_in_host")
        return Host(raw, "", "", "", "", userinfo, port, False, tuple(notes), url_rest)
    if host.endswith("."):
        host = host.rstrip(".")
        notes.append("trailing_dot")
    if not host:
        return Host(raw, "", "", "", "", userinfo, port, False, (*notes, "no_host"), url_rest)
    try:
        ip = ipaddress.ip_address(host)
        return Host(raw, str(ip), str(ip), str(ip), "", userinfo, port, True, tuple(notes), url_rest)
    except ValueError:
        pass
    labels = host.split(".")
    if _NUMERIC_LAST.match(labels[-1]):
        notes.append("numeric_host")
        return Host(raw, host, host, host, "", userinfo, port, True, tuple(notes), url_rest)
    ascii_labels: list[str] = []
    uni_labels: list[str] = []
    for label in labels:
        if not label.isascii():
            notes.append("idn")
            try:
                a = label.encode("idna").decode("ascii")
            except UnicodeError:
                notes.append("idna_invalid")
                a = label
            ascii_labels.append(a)
            uni_labels.append(label)
        else:
            u, ok = _unicode_label(label)
            if label.startswith("xn--"):
                notes.append("idn" if ok else "punycode_invalid")
            ascii_labels.append(label)
            uni_labels.append(u)
    ascii_host = ".".join(ascii_labels)
    reg, suffix = registrable_of(ascii_host, psl)
    return Host(
        raw=raw,
        host=ascii_host,
        unicode=".".join(uni_labels),
        registrable=reg,
        suffix=suffix,
        userinfo=userinfo,
        port=port,
        is_ip=False,
        notes=tuple(dict.fromkeys(notes)),
        rest=url_rest,
    )
