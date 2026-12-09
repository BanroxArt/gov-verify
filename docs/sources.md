# Sources

Every rule quotes one of the pages below. The exact sentences are in `src/govverify/sources.py`, with curly quotes and dashes as published. All pages were read on December 9, 2026. Requests from our build machine to consumer.ftc.gov got HTTP 404 for the article pages and 403 for the home page, so the FTC pages were read from Internet Archive captures; the capture time is given for each (UTC, from the archive's timestamp).

## Federal Trade Commission

- **How to spot fake FTC websites and FTC impersonators.** FTC Consumer Advice, consumer alert by BCP Staff, November 12, 2026.
  https://consumer.ftc.gov/consumer-alerts/2026/11/how-spot-fake-ftc-websites-and-ftc-impersonators
  Capture 2026-12-08 05:19:55 UTC. The incident this package was built from: more than 1 million imposter-scam reports and $3.5 billion reported lost last year; fake FTC agents with fake badges; cloned FTC sites ending in .com, .org, .us or .online; real FTC sites always end in .gov, including ReportFraud.ftc.gov; more than 30 imposter sites taken down since the Impersonation Rule took effect in April 2024; a real FTC employee will never say you have to "protect" your money by transferring it or giving someone cash.

- **How To Avoid Imposter Scams.** FTC Consumer Advice feature page.
  https://consumer.ftc.gov/features/how-avoid-imposter-scams
  Capture 2026-12-07 16:15:27 UTC. Linked from the alert ("spotting an FTC imposter scam"). Carries the banner line "The FTC will never threaten you, say you must transfer your money to 'protect it,' or tell you to withdraw cash or buy gold and give it to someone." and the signs list (move money to "protect" it, payment by gift cards or cryptocurrency, keep it secret, stay on the phone).

- **How To Avoid a Government Impersonation Scam.** FTC Consumer Advice article.
  https://consumer.ftc.gov/articles/how-avoid-government-impersonation-scam
  Capture 2026-12-06 11:51:23 UTC. Same banner line; "No government agency will demand you wire money or pay with gift cards, cryptocurrency, or a payment app."; "The FTC will never ask you for money, threaten to arrest you, or promise you a prize."

- **A real FTC employee won't text you their photo ID to "verify" their identity.** FTC consumer alert, June 2026 (from the URL path).
  https://consumer.ftc.gov/consumer-alerts/2026/06/real-ftc-employee-wont-text-you-their-photo-id-verify-their-identity
  Capture 2026-09-25 11:06:11 UTC. Badge and ID photos, contact by text or WhatsApp, recovery offers.

- **What To Know About Cryptocurrency and Scams.** FTC Consumer Advice article.
  https://consumer.ftc.gov/articles/what-know-about-cryptocurrency-and-scams
  Capture 2025-08-18 23:07:15 UTC, the most recent the archive returned. Government impersonators directing people to a cryptocurrency ATM. This is the oldest capture used; check the live page before relying on the wording.

## CISA .gov registry

- **.gov data.** Cybersecurity and Infrastructure Security Agency, .gov registry.
  https://github.com/cisagov/dotgov-data
  Licence: CC0 1.0 Universal (the repository's LICENSE file). The README says the repository "contains the official, full list of registered domains in the .gov zone", that three files "are updated daily (when there is activity)", and that the CSVs list second-level domains, not every hostname. `current-federal.csv` has the columns Domain name, Domain type, Organization name, Suborganization name, City, State, Security contact email; `current-full.csv` adds state, local, tribal and other non-federal domains. On December 9, 2026 `current-federal.csv` had 1,322 domains and was last changed in commit 5383e31 (2026-12-03 06:36 UTC).

The package does not ship either file and never downloads it. `tests/data/dotgov-fixture.csv` and `examples/dotgov-fixture.csv` hold 20 federal rows copied from `current-federal.csv`, with the Security contact email column left empty, plus one synthetic county row (`examplecounty.gov`). The loader never reads that column.

## Coverage (not quoted by any rule)

- WRTV Indianapolis, "Feds issue warning about fake FTC websites", December 8, 2026. https://www.wrtv.com/i-team/feds-issue-warning-about-fake-ftc-websites/

## Standards

- WHATWG URL Standard, host parsing and the special-scheme backslash rule. https://url.spec.whatwg.org/
- Public Suffix List format. https://publicsuffix.org/list/
- RFC 2606 and RFC 6761, reserved names used for every fake domain in the tests.
- RFC 8601, Authentication-Results header; RFC 7489, DMARC.
