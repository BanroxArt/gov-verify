# Sources

Every rule quotes one of the pages below. The exact sentences are in `src/govverify/sources.py`, with curly quotes and dashes as published. The citations below are the canonical FTC URLs. On the morning of December 9, 2026 (about 9:44 AM PT) the FTC pages answered HTTP 200 from our build machine, and the quotes were checked against those saved copies. From about 8:57 PM PT the same machine gets HTTP 404 for the FTC URLs; checked again at 11:10 PM PT on December 9, 2026, all six FTC URLs below still returned 404. The Bitcoin ATM Data Spotlight quote was checked against an Internet Archive capture from December 7, 2026 (08:34:33 UTC). Where an entry below gives an Internet Archive capture time, it is UTC, from the archive's timestamp.

## Federal Trade Commission

- **How to spot fake FTC websites and FTC impersonators.** FTC Consumer Advice, consumer alert by BCP Staff, November 12, 2026.
  https://consumer.ftc.gov/consumer-alerts/2026/11/how-spot-fake-ftc-websites-and-ftc-impersonators
  Capture 2026-12-08 05:19:55 UTC. The incident this package was built from: more than 1 million reports about imposter scams and $3.5 billion in reported losses "last year", for imposter scams of every kind; the alert gives no year; fake FTC agents with fake badges; cloned FTC sites ending in .com, .org, .us or .online (given as examples: "This includes"); real FTC sites always end in .gov, including ReportFraud.ftc.gov; the FTC "has demanded the removal of" more than 30 imposter sites since the Impersonation Rule took effect in April 2024 (it does not say they were removed); a real FTC employee will never say you have to "protect" your money by transferring it or giving someone cash.

- **FTC Data Show People Reported Losing $3.5 Billion to Imposter Scams in 2025.** FTC press release, June 15, 2026.
  https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025
  Internet Archive capture 2026-08-22 06:01:17 UTC. Cited only for the year of the $3.5 billion figure: "people reported losing a staggering $3.5 billion to imposter scams in 2025". No rule quotes it.

- **How To Avoid Imposter Scams.** FTC Consumer Advice feature page.
  https://consumer.ftc.gov/features/how-avoid-imposter-scams
  Capture 2026-12-07 16:15:27 UTC. Linked from the alert ("spotting an FTC imposter scam"). Carries the banner line "The FTC will never threaten you, say you must transfer your money to 'protect it,' or tell you to withdraw cash or buy gold and give it to someone." and the signs list (move money to "protect" it, payment by gift cards or cryptocurrency, keep it secret, stay on the phone).

- **How To Avoid a Government Impersonation Scam.** FTC Consumer Advice article.
  https://consumer.ftc.gov/articles/how-avoid-government-impersonation-scam
  Capture 2026-12-06 11:51:23 UTC. Same banner line; "No government agency will demand you wire money or pay with gift cards, cryptocurrency, or a payment app."; "The FTC will never ask you for money, threaten to arrest you, or promise you a prize."

- **A real FTC employee won't text you their photo ID to "verify" their identity.** FTC consumer alert, June 2026 (from the URL path).
  https://consumer.ftc.gov/consumer-alerts/2026/06/real-ftc-employee-wont-text-you-their-photo-id-verify-their-identity
  Capture 2026-09-25 11:06:11 UTC. Badge and ID photos, contact by text or WhatsApp, recovery offers.

- **Bitcoin ATMs: A payment portal for scammers.** FTC Consumer Protection Data Spotlight, September 3, 2024 (byline: "By Emma Fletcher September 3, 2024"; the page's `article:published_time` metadata says 2024-08-14, and the byline date is used here).
  https://www.ftc.gov/news-events/data-visualizations/data-spotlight/2024/09/bitcoin-atms-payment-portal-scammers
  Internet Archive capture 2026-12-07 08:34:33 UTC. GV-SCRIPT-CRYPTO carries its line "Real businesses and government agencies will never do that", about anyone who says "you need to use a Bitcoin ATM".
  This replaces "What To Know About Cryptocurrency and Scams" (https://consumer.ftc.gov/articles/what-know-about-cryptocurrency-and-scams). That article's URL returned HTTP 404 on December 9, 2026, and the latest Internet Archive capture of it, 2026-11-26 23:44:37 UTC, is also a 404. Its last capture with content is 2025-08-18 23:07:15 UTC, so the two sentences quoted from it before could no longer be checked against a current FTC page.

## CISA .gov registry

- **.gov data.** Cybersecurity and Infrastructure Security Agency, .gov registry.
  https://github.com/cisagov/dotgov-data
  Licence: CC0 1.0 Universal (the repository's LICENSE file). The README says the repository "contains the official, full list of registered domains in the .gov zone", that three files "are updated daily (when there is activity)", and that the CSVs list second-level domains, not every hostname. `current-federal.csv` has the columns Domain name, Domain type, Organization name, Suborganization name, City, State, Security contact email; `current-full.csv` adds state, local, tribal and other non-federal domains. On December 9, 2026 `current-federal.csv` had 1,322 domains and was last changed in commit 5383e31 (2026-12-03 06:36 UTC).

The package does not ship either file and never downloads it. `tests/data/dotgov-fixture.csv` and `examples/dotgov-fixture.csv` hold 20 federal rows copied from `current-federal.csv`, with the Security contact email column left empty, plus one synthetic county row (`examplecounty.gov`). The loader never reads that column.

## Coverage (not quoted by any rule)

- WRTV Indianapolis, "Feds issue warning about fake FTC websites", December 8, 2026. https://www.wrtv.com/i-team/feds-issue-warning-about-fake-ftc-websites/ The FTC attorney interviewed says of impostor report forms: "I've seen things like driver's licenses, passport numbers, social security numbers". That describes what she has seen, not what all fake forms collect.

## Standards

- WHATWG URL Standard, host parsing and the special-scheme backslash rule. https://url.spec.whatwg.org/
- Unicode UTS #46, IDNA compatibility processing and the IdnaMappingTable (status of U+2024, U+2025, U+2026 and the other compatibility dots). https://www.unicode.org/reports/tr46/
- Public Suffix List format. https://publicsuffix.org/list/
- RFC 2606 and RFC 6761, reserved names used for every fake domain in the tests.
- RFC 8601, Authentication-Results header; RFC 7489, DMARC.
