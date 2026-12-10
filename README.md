# gov-verify

Is this government contact real? A customer at the counter says "the FTC agent told me to move my money", or "I already reported it at this site". Give gov-verify what you have (the links, the From and Reply-To of the email, a saved copy of the page, and what the caller said, typed in as a description or transcript) and it checks each piece against the CISA .gov registry and against the things the FTC says a real government employee never asks for. It returns a disposition, the findings (those based on an FTC statement carry that sentence and its link), and a short note a teller or support agent can read to the customer.

Built and maintained by Art Akopian, CEO of [Banrox](https://banrox.com).

> **Engineering checklist, not legal advice.** `consistent` means the addresses you gave are .gov domains in the registry files you loaded and nothing in the script matched. It does not mean the person on the phone works for that agency. A copied logo or a photo of a badge does not establish who runs a site. Tested on synthetic data only: every non-.gov domain, page and message in the tests and examples is made up, and fake domains use the reserved `.example`, `.test` and `.invalid` names or `example.com`/`example.org`.

## Why

On November 12, 2026 the FTC published the consumer alert [How to spot fake FTC websites and FTC impersonators](https://consumer.ftc.gov/consumer-alerts/2026/11/how-spot-fake-ftc-websites-and-ftc-impersonators). What it says, in its words:

- "Last year, the Federal Trade Commission got more than 1 million reports about imposter scams, with reported losses of $3.5 billion." These are reports about imposter scams of every kind, not only FTC impersonators. The alert does not name the year. The FTC's June 15, 2026 press release [FTC Data Show People Reported Losing $3.5 Billion to Imposter Scams in 2025](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025) puts the $3.5 billion in 2025.
- Scammers "pretend to be FTC 'agents' and show you fake FTC credentials like a badge, and create websites that use the FTC's logo to mimic the FTC's official website."
- They clone the FTC's website, "sometimes using the FTC's name, logo, web design, or content", and "This includes scammy sites claiming to be the official FTC website that end in .com, .org, .us, or .online." The alert gives these endings as examples ("This includes"), not as a full list.
- "But real FTC websites always end in .gov", and that "includes ReportFraud.ftc.gov."
- "Since the FTC's Impersonation Rule took effect in April 2024, the agency has demanded the removal of more than 30 FTC imposter websites."
- "A real FTC employee will never say you have to 'protect' your money by transferring it or giving someone cash."

(Curly quotes are straightened here; the package keeps them exactly as published.)

WRTV Indianapolis covered the alert on December 8, 2026 ([Feds issue warning about fake FTC websites](https://www.wrtv.com/i-team/feds-issue-warning-about-fake-ftc-websites/)). In that interview an FTC attorney said of impostor report forms: "I've seen things like driver's licenses, passport numbers, social security numbers". That is what she said she has seen, not a list of what every fake form asks for. The segment is coverage. The rules below cite the FTC's own pages only.

The useful part for a bank is that most of this is checkable. Federal agencies are on .gov, and CISA publishes every registered .gov domain with its registrant. The FTC has written down, in plain sentences, what a real employee never says. A scam-intervention desk can hold the customer's story up against both in a minute. The note it offers for the customer is written in plain sentences for reading aloud. Some lines follow the FTC's wording closely ("A real FTC employee will never tell you to withdraw cash or give cash to someone, including a courier who comes to your home."), others add the desk's own words ("There is no safe account at the FTC or any other agency."), and the note does not name its sources. The exact FTC sentences, with source links, are printed with the findings above the note and by `govverify rules`.

Who uses it:

- A teller or branch manager with a customer who wants to withdraw cash, wire savings to a "safe account" or buy gold because a government agent told them to.
- A fraud investigator working a case where the customer "reported the scam" on a site that turned out to be a copy.
- A support agent with a forwarded email from "FTC Refunds" or a screenshot of a badge.

## Install and run

```
pip install -e .
```

Download the registry yourself. The package does not ship it and never fetches it:

```
curl -LO https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-federal.csv
# state, local, tribal and other non-federal domains as well:
curl -LO https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-full.csv
```

One case:

```
govverify check --dotgov current-federal.csv \
  --url 'https://reportfraud.ftc.gov@collect.example.invalid/form' \
  --from 'FTC Refund Department <help@ftc-refunds.example>' \
  --page saved.html --page-url 'https://reportfraud-ftc.example/' \
  --text 'He said he was an FTC agent and told her to move her savings to a safe account.'
```

Many cases, one JSON object per line in and out:

```
govverify batch --dotgov current-federal.csv examples/cases.jsonl
```

Fields in a batch line: `id`, `url` or `urls`, `from`, `reply_to`, `auth_results`, `page_file` (relative to the JSONL file), `page_url`, `text`, `text_file`, `agency`.

Other commands: `govverify host URL...` prints how a URL is parsed (host, Unicode form, registrable domain, user info, notes); `govverify rules` prints the script rules with the FTC sentences they carry.

Exit codes: 0 `consistent`, 3 `unverified`, 2 `impostor_likely`, 1 bad input. `batch` exits 2 when any case is `impostor_likely`, otherwise 0.

## Dispositions

Worst first.

| disposition | when |
|---|---|
| `impostor_likely` | at least one `high` finding |
| `unverified` | no `high`, at least one `warn`, or nothing that could be checked |
| `consistent` | every host is a listed .gov domain, every .gov sender has a DMARC pass, no rule fired |

A miss in a registry is never on its own a reason to call something fake. A .gov domain that is not in the files you loaded comes back `unverified`, with a note that the files can lag and that non-federal domains are only in `current-full.csv`.

## Rules

Hosts (every URL, the page URL, the From and Reply-To domains, and any absolute form action on a saved page):

| rule | severity | what |
|---|---|---|
| GV-GOV-OK | info | registrable .gov domain is in the loaded registry, with its registrant |
| GV-GOV-UNLISTED | warn | .gov domain not in the loaded files |
| GV-GOV-NOREGISTRY | warn | .gov domain, but no registry file loaded |
| GV-GOV-ORG | warn | the registrant is not the agency the contact claims to be |
| GV-LOOKALIKE | high / warn | non-.gov host built around a .gov domain or portal (below) |
| GV-NOT-GOV | warn | not .gov and not a look-alike |
| GV-HOST-USERINFO | high / warn | `https://reportfraud.ftc.gov@other.example/` style links |
| GV-HOST-BACKSLASH | high | `https://other.example\@reportfraud.ftc.gov` style links: a backslash ends the host, the host is not .gov, and a name ending in .gov (listed in the registry or not) or a strong look-alike is in the path |
| GV-HOST-SCRIPT | warn | a label mixes writing systems |
| GV-HOST-IDN | info | internationalised name, shown in both forms |
| GV-HOST-INVALID | warn | no host, an IP address, or a host with a character browsers refuse (a forbidden code point, or a compatibility dot such as U+2025) |

Saved page:

| rule | severity | what |
|---|---|---|
| GV-BRAND-OFFGOV | high / warn | agency name in the title, top headings or image alt text, or the "An official website of the United States government" banner, off .gov |
| GV-FORM-OFFGOV | high / warn | form asks for SSN, passport, driver's licence, card or bank login off .gov |
| GV-PAGE-NOHOST | warn | page given without the address it came from |

Email:

| rule | severity | what |
|---|---|---|
| GV-EMAIL-OFFGOV | high | display name claims an agency or "federal agent", address is not .gov |
| GV-EMAIL-REPLYTO | high / warn | Reply-To on another domain; high when From is .gov and Reply-To is not |
| GV-EMAIL-UNAUTH | warn | .gov From with no `dmarc=pass` for that domain in Authentication-Results |
| GV-EMAIL-AUTH-OK | info | `dmarc=pass` recorded for the From domain |

What the customer was told (each rule carries the FTC sentence it rests on; `govverify rules` prints them):

| rule | FTC basis |
|---|---|
| GV-SCRIPT-PROTECT | never say you must transfer your money to "protect it"; no "safe" account |
| GV-SCRIPT-CASH | never tell you to withdraw cash, or give it to a courier |
| GV-SCRIPT-GOLD | never tell you to buy gold and give it to someone |
| GV-SCRIPT-GIFTCARD | no government agency will demand payment with gift cards |
| GV-SCRIPT-CRYPTO | crypto ATM instructions; never demand that you pay with cryptocurrency |
| GV-SCRIPT-BADGE | a real FTC employee won't text you a photo of their employee ID |
| GV-SCRIPT-RECOVERY | won't offer to recover money lost in a scam and then ask you to pay or move money |
| GV-SCRIPT-SECRET | scammers tell you to keep it secret or stay on the phone (warn) |
| GV-SCRIPT-MESSAGING | a real FTC employee won't contact you by text or WhatsApp (warn) |
| GV-SCRIPT-THREAT | never threaten to arrest you or promise a prize (warn) |

The first seven are `high` when the text says the instruction came from someone claiming to be with the government (an agency name, "agent", "officer", "federal" and so on) and `warn` otherwise, because "withdraw cash" on its own is an ordinary thing to say at a bank. A match preceded in its sentence by a negation ("they never asked for gift cards") is skipped and counted in `negated_matches`.

Case: GV-NO-ANCHOR (warn) when nothing could be checked.

## How hosts are read

Scam links are written to be misread, and Python's `urlsplit` does not read them the way a browser does. The parser follows the WHATWG URL rules where it matters:

- Tabs and newlines inside the URL are dropped; leading and trailing spaces and controls are trimmed.
- For http(s) and the other special schemes, `\` is a path separator, including between the scheme and the host: `https:/\other.example/` opens other.example. `https://other.example\@reportfraud.ftc.gov/` opens other.example, with `@reportfraud.ftc.gov/` as the path; `urlsplit` alone would say ftc.gov. GV-HOST-BACKSLASH (high) fires when the host the browser goes to is not .gov and a name ending in `.gov`, or a strong look-alike of a .gov name, sits in that path. A name ending in `.gov` counts whether or not the registry file lists it, so `https://other.example\@notreal-agency-xyz.gov` is flagged with a registry loaded. The finding says which kind each name in the path is: `notreal-agency-xyz.gov` is "a name ending in .gov", and `ftc.gov.evil.example` is "a look-alike of a .gov name". If the host the browser goes to is itself .gov, as in `https://reportfraud.ftc.gov\@irs.gov`, the rule does not fire.
- The host is percent-decoded before it is checked. If the decoded host contains a character no browser allows in a host (`%5C`, `%2F`, `%40`, a space), the input comes back as GV-HOST-INVALID.
- Compatibility characters that NFKC would turn into dots, such as U+2025 TWO DOT LEADER (`‥` becomes `..`) and U+2026 HORIZONTAL ELLIPSIS, are disallowed by UTS #46, and browsers refuse them. They are not mapped; the host comes back as GV-HOST-INVALID with the note `disallowed_dot`. The full stops that UTS #46 does map (U+3002, U+FF0E, U+FF61) still count as dots.
- The last `@` in the authority ends the user info. `https://reportfraud.ftc.gov@collect.example.invalid/` opens collect.example.invalid, and GV-HOST-USERINFO says so.
- After percent-decoding (`ftc.gov%2eother.example`), the host is NFKC-mapped (full-width letters) and lower-cased. A trailing dot is dropped and noted.
- Labels are kept in ASCII (punycode, used for registry lookups) and Unicode (used for script and confusable checks). Invalid punycode is noted, not raised.
- Defanged indicators from case notes (`hxxps`, `[.]`, `(dot)`) are re-fanged.

Registrable domain: .gov is a one-label suffix and nothing registers below second level, so for .gov it is always the last two labels. Off .gov, a short built-in list of multi-label suffixes is used (co.uk, com.au and similar). For exact answers load the Public Suffix List you already have with `--psl public_suffix_list.dat`; rules, wildcards and exceptions are supported. Nothing large is vendored.

## How look-alikes are found

Labels are folded first: accents dropped, Cyrillic and Greek letters that render like Latin ones mapped across, and 0/1/3/5/7 read as o/l/e/s/t. Then, from most to least specific:

1. **gov-inside**: a listed .gov domain appears as labels inside another registrable domain, for example `ftc.gov.refunds.example.com`. Every domain in the loaded registry is a seed, so this covers all of them with no list to maintain.
2. **confusable-gov**: a .gov name written with look-alike letters, in the name or in the `gov` itself.
3. **concatenated**: a listed .gov domain or portal host written as one label, `ftc-gov.example`, `reportfraudftc.example`, `myssagov.example`. Matches start at a label or hyphen boundary, optionally after a filler word ("my", "secure", "official"), and end at one or run into a filler ("ftcgovrefund"), so `thaigovernment` is not read as `ai.gov` nor `cagovernment` as `ca.gov`.
4. **portal-word**: a distinctive word from the reviewed list (`reportfraud`, `identitytheft`, `consumerfinance`, `socialsecurity`, `treasury` and a few more) is contained in a label, or for words of ten letters or more is one edit away (two from fourteen). Shorter words get no typo allowance: `treasure` is one edit from `treasury`.
5. **short-name**: an agency short name (`ftc`, `irs`, `ssa`, `fbi` ...) as a whole hyphen-separated token, or next to a filler (`ftcrefund`). This is `warn`, not `high`: short names collide with honest names.

The first four are `high`. When the host's suffix is one of the examples in the FTC alert (.com, .org, .us, .online), the finding also carries the FTC sentence that lists them. The alert introduces the list with "This includes", so other endings are possible and get no extra sentence. Seeds 1 to 3 come from the registry file you load plus the reviewed list in `src/govverify/data/agencies.toml`; 4 and 5 come from the reviewed list only, because registry labels include ordinary words ("energy", "data") that would flag honest sites.

## What it does not do

- It never fetches anything: not the suspect site, not the registry, not RDAP. Pages are read from the copy you saved.
- It does not take audio. What the caller said is checked only as text that someone typed: a description of the call, a pasted message, or a transcript. There is no speech-to-text step.
- It does not prove identity. A real .gov address on an email with a DMARC pass says the domain sent it, not that the sender is who they claim to be on the phone.
- The registry lists registered second-level domains, not hostnames. A listed domain can still host a compromised page; GV-GOV-ORG catches the case where the registrant is a different body from the one claimed, nothing more.
- Some federal services run on other suffixes (.mil, and a few on .com or .us). They come back `unverified` with GV-NOT-GOV. USPS is not in the short-name list for that reason.
- The script rules are regular expressions over English text. Paraphrases they do not anticipate are missed; a negation earlier in the same sentence can hide a real instruction ("I never thought he'd tell me to withdraw cash"). The disposition falls back to the host checks in those cases.
- Page brand detection looks at the title, the first headings, image alt text and the USWDS banner, not at body text, so a news article about the FTC is not flagged. A clone that names the agency only in body text and asks for nothing is missed.
- The reviewed agency list is short and federal. State attorneys general, sheriffs and courts are covered by the registry checks when `current-full.csv` is loaded, but not by the look-alike word list.

## Layout

| file | what |
|---|---|
| `hosts.py` | URL and host parsing, registrable domain, Public Suffix List loader |
| `registry.py` | CISA dotgov CSVs; the security contact column is never read |
| `agencies.py`, `data/agencies.toml` | reviewed agencies, portal hosts, name matching |
| `lookalike.py` | folding, edit distance, the five look-alike tests |
| `page.py` | saved page: title, headings, alt text, banner, form fields |
| `mailcheck.py` | From, Reply-To, Authentication-Results |
| `script.py` | the script rules and their FTC sentences |
| `verify.py` | the GV rules and the disposition |
| `note.py` | the note read to the customer |
| `sources.py` | sources and the exact quotes |

Standard library only, Python 3.11+. Sources are in `docs/sources.md`.

## Licence

MIT. Copyright (c) 2026 Banrox Inc.
