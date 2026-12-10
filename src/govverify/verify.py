"""The GV rules and the disposition for one case.

A case is whatever the desk has: links, a From and Reply-To, a saved page,
and what the customer was told. Dispositions, worst first:

``impostor_likely``
    At least one ``high`` finding: a non-.gov host built to read as a .gov
    domain, a government-branded page or form off .gov, an agency display
    name on a non-.gov sender, or an instruction the FTC says a real
    government employee never gives.
``unverified``
    Nothing high, but something is missing or does not line up: a .gov
    domain not in the registry files loaded, a .gov sender with no DMARC
    pass, a non-.gov site, or no host to check at all. A miss in a registry
    is never on its own a reason to call something fake.
``consistent``
    Every host is a .gov domain in the loaded registry, every .gov sender has
    a DMARC pass, and no rule fired. That says the addresses are the
    agency's. It does not say the person on the phone works there.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from . import mailcheck, script
from .agencies import Agency, AgencyMatcher
from .hosts import Host, SuffixList, parse
from .lookalike import SeedIndex
from .note import intervention
from .page import PageFacts, brand_spots, extract
from .registry import Registry
from .sources import Q, Quote

SEVERITY_ORDER = {"high": 0, "warn": 1, "info": 2}
FTC_NAMED_TLDS = frozenset({"com", "org", "us", "online"})
GOVISH_DISPLAY = script.GOV_CONTEXT


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    message: str
    subject: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    quotes: tuple[Quote, ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "subject": self.subject,
            "message": self.message,
            "evidence": self.evidence,
            "quotes": [q.to_json() for q in self.quotes],
        }


@dataclass
class Case:
    id: str = ""
    urls: list[str] = field(default_factory=list)
    from_: str = ""
    reply_to: str = ""
    auth_results: str = ""
    page_html: str | None = None
    page_url: str = ""
    text: str = ""
    agency: str = ""


@dataclass
class Report:
    case_id: str
    disposition: str
    findings: list[Finding]
    hosts: list[dict[str, Any]]
    claimed_agencies: list[str]
    page: PageFacts | None
    note: str
    negated_matches: int = 0
    registry: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.case_id,
            "disposition": self.disposition,
            "claimed_agencies": self.claimed_agencies,
            "findings": [f.to_json() for f in self.findings],
            "hosts": self.hosts,
            "page": self.page.to_json() if self.page else None,
            "negated_matches": self.negated_matches,
            "registry_files": self.registry,
            "intervention_note": self.note,
        }


class Checker:
    def __init__(
        self,
        registry: Registry | None,
        agencies: list[Agency],
        psl: SuffixList | None = None,
    ) -> None:
        self.registry = registry
        self.agencies = agencies
        self.matcher = AgencyMatcher(agencies)
        self.seeds = SeedIndex(set(registry.domains) if registry else set(), agencies)
        self.psl = psl

    # -- hosts -------------------------------------------------------------

    def _gov_names_in(self, text: str) -> list[tuple[str, str]]:
        """Host-like pieces of a path or query that end in .gov or are built around a .gov name.

        Returns ``(name, kind)`` pairs. ``kind`` is ``"gov"`` when the name ends in
        .gov, whether or not a loaded registry lists it, and ``"lookalike"`` when it
        is not a .gov name but is a strong look-alike of one (``ftc.gov.evil.example``,
        ``ftc-gov.example``).
        """
        text = unquote(text)
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for piece in re.split(r"[^\w.\-]+", text):
            piece = piece.strip(".-_").lower()
            if "." not in piece:
                continue
            cand = parse(piece, self.psl)
            if not cand.host or cand.is_ip:
                continue
            if cand.is_gov:
                kind = "gov"
            elif any(hit.strong for hit in self.seeds.check(cand)):
                kind = "lookalike"
            else:
                continue
            if cand.host not in seen:
                seen.add(cand.host)
                out.append((cand.host, kind))
        return out

    def _host(self, role: str, h: Host, claimed: list[Agency], out: list[Finding]) -> bool:
        """Findings for one host. Returns True when it looks like government."""
        subj = f"{role}: {h.raw.strip()[:120]}"
        if not h.host:
            out.append(Finding("GV-HOST-INVALID", "warn", "No host could be read from this input.", subj))
            return False
        if h.is_ip:
            out.append(
                Finding(
                    "GV-HOST-INVALID",
                    "warn",
                    f"{h.host} is an IP address, not a name. No government site is reached this way.",
                    subj,
                    quotes=(Q["alert_gov"],),
                )
            )
            return False
        govish = False
        if "backslash_as_slash" in h.notes and role not in ("from", "reply_to") and not h.is_gov:
            # The real host is not .gov and a backslash pushes a .gov name, or a
            # look-alike of one, into the path. That is a disguise on its own, so the
            # registry is not consulted for the name in the path.
            shown = self._gov_names_in(h.rest)
            if shown:
                govish = True
                names = ", ".join(name for name, _ in shown)
                described = ", ".join(
                    f"{name} ({'a name ending in .gov' if kind == 'gov' else 'a look-alike of a .gov name'})"
                    for name, kind in shown
                )
                verb = "is" if len(shown) == 1 else "are"
                out.append(
                    Finding(
                        "GV-HOST-BACKSLASH",
                        "high",
                        f"A backslash ends the host here, because browsers read '\\' as '/' in http(s) "
                        f"URLs (WHATWG URL Standard). The browser goes to {h.host or 'no host'}; "
                        f"{described} {verb} in the path, where it reads like the site. A parser that "
                        f"keeps the backslash, as Python's urlsplit does, can report {names} as the host.",
                        subj,
                        {
                            "host": h.host,
                            "shown_in_path": [name for name, _ in shown],
                            "shown_kinds": [kind for _, kind in shown],
                            "rest": h.rest[:200],
                        },
                        (Q["alert_gov"],),
                    )
                )
        if h.userinfo and role != "from" and role != "reply_to" and "." in h.userinfo:
            inner = parse(h.userinfo, self.psl)
            fake = inner.is_gov or bool(self.seeds.check(inner))
            govish = govish or fake
            out.append(
                Finding(
                    "GV-HOST-USERINFO",
                    "high" if fake else "warn",
                    f"The text before '@' ({h.userinfo}) is a user name, not the site. "
                    f"The browser goes to {h.host}.",
                    subj,
                    {"userinfo": h.userinfo, "host": h.host},
                    (Q["alert_gov"],),
                )
            )
        if "idn" in h.notes:
            out.append(
                Finding(
                    "GV-HOST-IDN",
                    "info",
                    f"Internationalised name: {h.host} displays as {h.unicode}.",
                    subj,
                    {"ascii": h.host, "unicode": h.unicode},
                )
            )
        mixed = h.mixed_script_labels
        if mixed:
            out.append(
                Finding(
                    "GV-HOST-SCRIPT",
                    "warn",
                    "Label mixes writing systems, which is how look-alike letters are slipped in: "
                    + ", ".join(mixed),
                    subj,
                    {"labels": mixed},
                )
            )
        hits = self.seeds.check(h)
        if hits:
            # One finding per host, from the most specific test; the rest go in evidence.
            hit = hits[0]
            govish = True
            quotes = [Q["alert_clone"], Q["alert_gov"]]
            named = h.suffix in FTC_NAMED_TLDS
            if named:
                quotes.insert(1, Q["alert_tlds"])
            out.append(
                Finding(
                    "GV-LOOKALIKE",
                    "high" if hit.strong else "warn",
                    f"{h.unicode} is not a .gov site but is built around {hit.seed} ({hit.how}).",
                    subj,
                    {
                        **hit.to_json(),
                        "registrable": h.registrable,
                        "ftc_named_tld": named,
                        "also": [x.to_json() for x in hits[1:]],
                    },
                    tuple(quotes),
                )
            )
        if h.is_gov:
            govish = True
            self._gov(h, claimed, subj, out)
        elif not hits:
            out.append(
                Finding(
                    "GV-NOT-GOV",
                    "warn",
                    f"{h.registrable} does not end in .gov, so it is not a federal agency's site or address.",
                    subj,
                    {"registrable": h.registrable},
                    (Q["alert_gov"],),
                )
            )
        return govish

    def _gov(self, h: Host, claimed: list[Agency], subj: str, out: list[Finding]) -> None:
        if self.registry is None:
            out.append(
                Finding(
                    "GV-GOV-NOREGISTRY",
                    "warn",
                    f"{h.registrable} ends in .gov, but no registry file is loaded to look it up "
                    "(pass --dotgov current-federal.csv).",
                    subj,
                )
            )
            return
        rec = self.registry.get(h.registrable)
        if rec is None:
            extra = (
                " Only federal domains are loaded; state, local and tribal ones are in current-full.csv."
                if self.registry.federal_only
                else ""
            )
            out.append(
                Finding(
                    "GV-GOV-UNLISTED",
                    "warn",
                    f"{h.registrable} is not in the loaded .gov registry files. The files can lag new "
                    f"registrations by a day or more.{extra} Not listed is not the same as fake.",
                    subj,
                    {"registrable": h.registrable, "files": self.registry.labels},
                    (Q["dotgov_daily"], Q["dotgov_sld"]),
                )
            )
            return
        out.append(
            Finding(
                "GV-GOV-OK",
                "info",
                f"{h.registrable} is in the .gov registry: {rec.org}"
                + (f" / {rec.suborg}" if rec.suborg else "")
                + f" ({rec.type}).",
                subj,
                rec.to_json(),
                (Q["dotgov_full"],),
            )
        )
        for a in claimed:
            if h.registrable in a.registrables or rec.org in a.orgs or rec.suborg in a.orgs:
                continue
            out.append(
                Finding(
                    "GV-GOV-ORG",
                    "warn",
                    f"The contact claims to be {a.display}, but {h.registrable} is registered to "
                    f"{rec.org}{' / ' + rec.suborg if rec.suborg else ''}.",
                    subj,
                    {"claimed": a.key, "registrant": rec.org, "suborganization": rec.suborg},
                )
            )

    # -- one case ----------------------------------------------------------

    def check(self, case: Case) -> Report:
        findings: list[Finding] = []
        claimed: dict[str, Agency] = {}
        if case.agency:
            a = self.matcher.by_key(case.agency)
            if a:
                claimed[a.key] = a
        frm = mailcheck.parse_address(case.from_)
        rto = mailcheck.parse_address(case.reply_to)
        for addr in (frm, rto):
            if addr:
                for a in self.matcher.find(addr.display):
                    claimed.setdefault(a.key, a)
        for a in self.matcher.find(case.text):
            claimed.setdefault(a.key, a)
        facts = extract(case.page_html) if case.page_html is not None else None
        page_brand: list[Agency] = []
        if facts:
            for spot in brand_spots(facts):
                for a in self.matcher.find(spot):
                    if a.key not in {b.key for b in page_brand}:
                        page_brand.append(a)
                    claimed.setdefault(a.key, a)
        agencies = list(claimed.values())

        hosts: list[dict[str, Any]] = []
        any_gov_look = False

        def run(role: str, raw: str) -> Host:
            nonlocal any_gov_look
            h = parse(raw, self.psl)
            hosts.append({"role": role, **h.to_json()})
            any_gov_look = self._host(role, h, agencies, findings) or any_gov_look
            return h

        for u in case.urls:
            if u.strip():
                run("url", u)
        page_host = run("page", case.page_url) if case.page_url.strip() else None
        self._email(frm, rto, case.auth_results, run, findings)
        if facts is not None:
            self._page(facts, page_host, page_brand, agencies, run, findings, any_gov_look)

        hits, negated, _ = script.scan(case.text) if case.text.strip() else ([], 0, False)
        for sh in hits:
            sev = "high" if sh.rule.escalates and (sh.context or agencies) else "warn"
            findings.append(
                Finding(
                    sh.rule.id,
                    sev,
                    f"{sh.rule.title}."
                    + ("" if sev == "high" or not sh.rule.escalates else " No agency is named in the text."),
                    "text",
                    {"excerpt": sh.excerpt, "government_context": sh.context or bool(agencies)},
                    sh.rule.quotes,
                )
            )

        if not any(
            f.severity in ("high", "warn") or f.rule in ("GV-GOV-OK", "GV-EMAIL-AUTH-OK") for f in findings
        ):
            findings.append(
                Finding(
                    "GV-NO-ANCHOR",
                    "warn",
                    "Nothing in this case could be checked against the .gov registry: no link, sender "
                    "or page, or the text matched no rule. Ask for the link or the sender address.",
                    "case",
                )
            )
        findings = _dedupe(findings)
        findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule))
        disposition = (
            "impostor_likely"
            if any(f.severity == "high" for f in findings)
            else "unverified"
            if any(f.severity == "warn" for f in findings)
            else "consistent"
        )
        return Report(
            case_id=case.id,
            disposition=disposition,
            findings=findings,
            hosts=hosts,
            claimed_agencies=[a.display for a in agencies],
            page=facts,
            note=intervention(disposition, findings, agencies),
            negated_matches=negated,
            registry=self.registry.labels if self.registry else [],
        )

    def _email(
        self,
        frm: mailcheck.Address | None,
        rto: mailcheck.Address | None,
        auth: str,
        run: Any,
        out: list[Finding],
    ) -> None:
        if frm is None and rto is None:
            return
        fh = run("from", frm.domain) if frm and frm.domain else None
        rh = run("reply_to", rto.domain) if rto and rto.domain else None
        if frm and fh is not None:
            claims = bool(self.matcher.find(frm.display)) or bool(
                frm.display and GOVISH_DISPLAY.search(frm.display)
            )
            if claims and not fh.is_gov:
                out.append(
                    Finding(
                        "GV-EMAIL-OFFGOV",
                        "high",
                        f"The sender's name '{frm.display}' claims a government agency, but the address "
                        f"is on {fh.registrable}, which is not .gov.",
                        f"from: {frm.address}",
                        {"display": frm.display, "domain": fh.registrable},
                        (Q["alert_gov"], Q["gov_contact"]),
                    )
                )
            if fh.is_gov:
                passes = [
                    d
                    for d in mailcheck.parse_auth_results(auth)
                    if d.result == "pass" and d.header_from in (fh.host, fh.registrable)
                ]
                if passes:
                    out.append(
                        Finding(
                            "GV-EMAIL-AUTH-OK",
                            "info",
                            f"Authentication-Results records dmarc=pass for {passes[0].header_from}.",
                            f"from: {frm.address}",
                            {"header_from": passes[0].header_from},
                        )
                    )
                else:
                    out.append(
                        Finding(
                            "GV-EMAIL-UNAUTH",
                            "warn",
                            f"The From address is on {fh.registrable}, but there is no dmarc=pass for it "
                            "in the Authentication-Results given. A From line alone is easy to forge.",
                            f"from: {frm.address}",
                        )
                    )
        if fh is not None and rh is not None and fh.registrable != rh.registrable:
            sev = "high" if fh.is_gov and not rh.is_gov else "warn"
            out.append(
                Finding(
                    "GV-EMAIL-REPLYTO",
                    sev,
                    f"Replies go to {rh.registrable}, not to the sender's {fh.registrable}.",
                    f"reply_to: {rto.address if rto else ''}",
                    {"from": fh.registrable, "reply_to": rh.registrable},
                    (Q["gov_contact"],),
                )
            )

    def _page(
        self,
        facts: PageFacts,
        page_host: Host | None,
        brand: list[Agency],
        claimed: list[Agency],
        run: Any,
        out: list[Finding],
        any_gov_look: bool,
    ) -> None:
        on_gov = bool(
            page_host and page_host.is_gov and self.registry and page_host.registrable in self.registry
        )
        if page_host is None:
            out.append(
                Finding(
                    "GV-PAGE-NOHOST",
                    "warn",
                    "A saved page was given without the address it came from (--page-url), so it "
                    "cannot be tied to a .gov domain. The page's own canonical link is not trusted.",
                    "page",
                )
            )
        if on_gov:
            return
        where = page_host.registrable if page_host else "an unknown host"
        sure = page_host is not None and not page_host.is_gov
        if facts.banner or brand:
            strong = bool(facts.banner) or bool(facts.asks_for)
            out.append(
                Finding(
                    "GV-BRAND-OFFGOV",
                    "high" if sure and strong else "warn",
                    "The page presents itself as "
                    + (", ".join(a.display for a in brand) if brand else "a U.S. government site")
                    + f" on {where}."
                    + (
                        " It carries the 'official website of the United States government' banner."
                        if facts.banner
                        else ""
                    ),
                    "page",
                    {"agencies": [a.key for a in brand], "banner": facts.banner, "title": facts.title},
                    (Q["alert_clone"], Q["alert_gov"]),
                )
            )
        if facts.asks_for:
            asks = ", ".join(k.replace("_", " ") for k in facts.asks_for)
            gov_claim = bool(facts.banner or brand or claimed or any_gov_look)
            out.append(
                Finding(
                    "GV-FORM-OFFGOV",
                    "high" if sure and gov_claim else "warn",
                    f"The page's form asks for {asks} on {where}.",
                    "page",
                    {"asks_for": facts.asks_for, "fields": {k: v[:3] for k, v in facts.form_fields.items()}},
                    (Q["alert_clone"], Q["gov_info"]),
                )
            )
        for action in facts.form_actions:
            if "://" in action or action.startswith("//"):
                h = parse(action, self.psl)
                if page_host is None or h.registrable != page_host.registrable:
                    run("form_action", action)


def _dedupe(fs: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out = []
    for f in fs:
        k = (f.rule, f.subject, f.message)
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out
