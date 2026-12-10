# Changelog

## 0.1.0 – 2026-12-09

- GV-HOST-BACKSLASH: a name ending in .gov in the path now counts whether or not a loaded registry lists it. With a registry loaded, `https://evil.example\@notreal-agency-xyz.gov` came back `unverified`; it is now `impostor_likely`, as it already was with no registry.
- GV-HOST-BACKSLASH: the finding says what each name in the path is. A name ending in .gov is "a name ending in .gov"; a non-.gov host such as `ftc.gov.evil.example` is "a look-alike of a .gov name". The evidence gains `shown_kinds`, in the same order as `shown_in_path`.
- GV-HOST-BACKSLASH no longer fires when the host the browser goes to is itself .gov, as in `https://reportfraud.ftc.gov\@irs.gov`, which came back `impostor_likely` before.
- The Bitcoin ATM Data Spotlight is dated September 3, 2024, its byline date, in `sources.py` and the docs. It was stored as 2024-08, from the page's `article:published_time` metadata.
- Parser: a character that NFKC compatibility-maps to "." but that UTS #46 disallows (U+2025 TWO DOT LEADER, which becomes "..", and U+2024, U+2026, U+FE19, U+FE30, U+FE52, U+2488..U+249B, U+1F100, U+33C2, U+33C7, U+33D8) is no longer mapped. A host containing one comes back empty with the note `disallowed_dot`. Before, `0‥A` gave the host `0..a` with registrable `0.a`, and the property test `test_parse_never_raises` failed on it.
- Parser: empty labels stay in the registrable domain and suffix, so both are always suffixes of the host on a label boundary (`a..b.com` keeps `b.com`).
- Parser: a host whose percent-decoded form contains a forbidden domain code point (`%5C`, `%2F`, `%40`, space) comes back empty with the note `forbidden_in_host`, as browsers refuse it. Before, `https://evil.example%5c%40reportfraud.ftc.gov` was read as host `evil.example\@reportfraud.ftc.gov` and came back `consistent`.
- Parser: for special schemes the authority starts after the colon and any run of "/" and "\", so `https:/\evil.example/` and `https:evil.example/` open evil.example. Before, both were read as host `https`.
- New rule GV-HOST-BACKSLASH (high): a backslash ends the host and a .gov name or strong look-alike appears in the path, as in `https://evil.example\@reportfraud.ftc.gov`. The finding says the browser goes to the first host and names the parser mismatch. Mixed-slash (`\/`, `/\`) and backslash plus encoded-at (`\%40`) forms are covered.
- Wording checked against the FTC alert of November 12, 2026: the FTC "demanded the removal of" more than 30 imposter sites; the 1 million reports and $3.5 billion cover all imposter scams and the alert gives no year (the year 2025 is cited to the FTC's June 15, 2026 press release); the .com/.org/.us/.online endings are examples; the WRTV interview is coverage and quotes what the FTC attorney said she has seen. The README no longer says the note reads the FTC's words back to the customer.
- The crypto-ATM citation now points to the FTC Data Spotlight "Bitcoin ATMs: A payment portal for scammers" (September 3, 2024, the byline date). The earlier source, "What To Know About Cryptocurrency and Scams", returned HTTP 404 on December 9, 2026.
- Docs say the tool checks typed call descriptions and transcripts, not audio.
- Host parsing after the WHATWG URL rules: user info, backslashes, percent-encoded and full-width hosts, ideographic dots, trailing dots, IDNA in both directions, defanged input.
- Registrable domains: .gov as a one-label suffix, a short built-in multi-label list, and an optional Public Suffix List file.
- CISA dotgov CSV loader that never reads the security contact column.
- Look-alike tests: gov-inside, confusable-gov, concatenated, portal-word, short-name.
- Saved pages: title, headings, alt text, the USWDS banner, form fields for SSN, passport, driver's licence, card and bank login, form actions.
- Email: agency display names off .gov, Reply-To mismatch, DMARC result from Authentication-Results.
- Script rules for the FTC's "never" statements, each with the FTC sentence it rests on, and a note to read to the customer.
- Dispositions impostor_likely / unverified / consistent; a registry miss alone is never impostor_likely.
- CLI: check, batch (JSONL), host, rules.
