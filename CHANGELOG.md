# Changelog

## 0.1.0 (2026-12-09)

- First release.
- Host parsing after the WHATWG URL rules: user info, backslashes, percent-encoded and full-width hosts, ideographic dots, trailing dots, IDNA in both directions, defanged input.
- Registrable domains: .gov as a one-label suffix, a short built-in multi-label list, and an optional Public Suffix List file.
- CISA dotgov CSV loader that never reads the security contact column.
- Look-alike tests: gov-inside, confusable-gov, concatenated, portal-word, short-name.
- Saved pages: title, headings, alt text, the USWDS banner, form fields for SSN, passport, driver's licence, card and bank login, form actions.
- Email: agency display names off .gov, Reply-To mismatch, DMARC result from Authentication-Results.
- Script rules for the FTC's "never" statements, each with the FTC sentence it rests on, and a note to read to the customer.
- Dispositions impostor_likely / unverified / consistent; a registry miss alone is never impostor_likely.
- CLI: check, batch (JSONL), host, rules.
