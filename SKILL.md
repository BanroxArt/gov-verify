---
name: gov-verify
description: Check whether a government contact is real, using the govverify package from this repo. Compares links, email From and Reply-To, a saved copy of a page and what the caller said with the CISA .gov registry and the FTC's list of things a real government employee never asks for, and writes a note a teller can read to the customer. Use when a customer says an FTC, IRS, SSA or other "agent" told them to move, withdraw or protect money, or that they reported a scam on some site. Engineering checklist only, not legal advice.
---

# gov-verify

You help a bank or support agent decide whether a "government" contact is who it says it is. Say early and plainly that a clean result is not proof the caller works for the agency.

## 1. Collect the case

- Ask for every link the customer was sent or typed, the email's From and Reply-To (and Authentication-Results if they can get the headers), a saved copy of any page they filled in, and what they were told to do, as typed text: their description of the call, a pasted message or a transcript. The tool does not take audio.
- Do not open the suspect site. Ask for a saved copy from their sandbox or scanner, and the address it came from.

## 2. Load the registry

- The user downloads `current-federal.csv` (and `current-full.csv` for state, local and tribal) from https://github.com/cisagov/dotgov-data. Pass both with `--dotgov`.

## 3. Check

- `govverify check --dotgov current-federal.csv --url ... --from ... --reply-to ... --page page.html --page-url ... --text "..."`
- Walk through each high finding with its evidence and the FTC sentence it carries.
- For `unverified`, say what was missing and what would settle it: for GV-GOV-UNLISTED, the full registry file or the agency's own published contact page; for GV-EMAIL-UNAUTH, the message headers. Never call something fake only because it is not in a registry file.

## 4. Talk to the customer

- If the disposition is `impostor_likely` or any GV-SCRIPT rule fired, offer the `intervention_note` text. It is written to be read aloud and points to ReportFraud.ftc.gov, typed in by hand.

## 5. After

- The customer, or the bank under its own procedures, may report it at ReportFraud.ftc.gov. You do not file reports or contact anyone.

End with: engineering checklist, not legal advice; tested on synthetic data only.
