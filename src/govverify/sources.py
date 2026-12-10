"""Primary sources and the exact sentences the rules quote.

Every quote is copied from the source as published, curly quotes and dashes
included (written as escapes here). ``docs/sources.md`` lists how and when each
page was read.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    key: str
    title: str
    publisher: str
    date: str
    url: str


@dataclass(frozen=True)
class Quote:
    source: str
    text: str

    def to_json(self) -> dict[str, str]:
        s = SOURCES[self.source]
        return {"text": self.text, "source": s.title, "publisher": s.publisher, "date": s.date, "url": s.url}


SOURCES: dict[str, Source] = {
    "ftc-alert": Source(
        "ftc-alert",
        "How to spot fake FTC websites and FTC impersonators",
        "Federal Trade Commission, Consumer Advice (BCP Staff)",
        "2026-11-12",
        "https://consumer.ftc.gov/consumer-alerts/2026/11/how-spot-fake-ftc-websites-and-ftc-impersonators",
    ),
    "ftc-imposter": Source(
        "ftc-imposter",
        "How To Avoid Imposter Scams",
        "Federal Trade Commission, Consumer Advice",
        "",
        "https://consumer.ftc.gov/features/how-avoid-imposter-scams",
    ),
    "ftc-govimp": Source(
        "ftc-govimp",
        "How To Avoid a Government Impersonation Scam",
        "Federal Trade Commission, Consumer Advice",
        "",
        "https://consumer.ftc.gov/articles/how-avoid-government-impersonation-scam",
    ),
    "ftc-photoid": Source(
        "ftc-photoid",
        "A real FTC employee won\u2019t text you their photo ID to \u201cverify\u201d their identity",
        "Federal Trade Commission, Consumer Advice",
        "2026-06",
        "https://consumer.ftc.gov/consumer-alerts/2026/06/real-ftc-employee-wont-text-you-their-photo-id-verify-their-identity",
    ),
    "ftc-btm": Source(
        "ftc-btm",
        "Bitcoin ATMs: A payment portal for scammers",
        "Federal Trade Commission, Consumer Protection Data Spotlight",
        "2024-09-03",
        "https://www.ftc.gov/news-events/data-visualizations/data-spotlight/2024/09/bitcoin-atms-payment-portal-scammers",
    ),
    "dotgov": Source(
        "dotgov",
        ".gov data (README, current-federal.csv, current-full.csv)",
        "Cybersecurity and Infrastructure Security Agency, .gov registry",
        "",
        "https://github.com/cisagov/dotgov-data",
    ),
}

Q: dict[str, Quote] = {
    "alert_reports": Quote(
        "ftc-alert",
        "Last year, the Federal Trade Commission got more than 1 million reports about imposter scams, with reported losses of $3.5 billion.",
    ),
    "alert_badge": Quote(
        "ftc-alert",
        "That\u2019s why they impersonate FTC employees (using real and made-up identities), pretend to be FTC \u201cagents\u201d and show you fake FTC credentials like a badge, and create websites that use the FTC\u2019s logo to mimic the FTC\u2019s official website.",
    ),
    "alert_removals": Quote(
        "ftc-alert",
        "Since the FTC\u2019s Impersonation Rule took effect in April 2024, the agency has demanded the removal of more than 30 FTC imposter websites.",
    ),
    "alert_clone": Quote(
        "ftc-alert",
        "Scammers clone the FTC\u2019s website \u2014 sometimes using the FTC\u2019s name, logo, web design, or content \u2014 to trick you into believing it\u2019s a real FTC website and steal your personal information.",
    ),
    "alert_tlds": Quote(
        "ftc-alert",
        "This includes scammy sites claiming to be the official FTC website that end in .com, .org, .us, or .online.",
    ),
    "alert_gov": Quote(
        "ftc-alert", "But real FTC websites always end in .gov \u2014 that includes ReportFraud.ftc.gov."
    ),
    "alert_protect": Quote(
        "ftc-alert",
        "A real FTC employee will never say you have to \u201cprotect\u201d your money by transferring it or giving someone cash.",
    ),
    "alert_report": Quote(
        "ftc-alert",
        "If you spot an FTC imposter scam \u2014 or any other type of scam \u2014 report it to the Federal Trade Commission at ReportFraud.ftc.gov.",
    ),
    "hub_never": Quote(
        "ftc-imposter",
        "The FTC will never threaten you, say you must transfer your money to \u201cprotect it,\u201d or tell you to withdraw cash or buy gold and give it to someone.",
    ),
    "hub_legit": Quote(
        "ftc-imposter",
        'Legitimate organizations will never tell you to wire funds, withdraw cash for a courier, buy gold bars, or move money into a "safe" account to \u201cprotect\u201d it.',
    ),
    "hub_payment": Quote(
        "ftc-imposter",
        "Scammers demand payment by bank transfer, payment app, cryptocurrency, wire transfer, or gift cards.",
    ),
    "hub_secret": Quote(
        "ftc-imposter", "Scammers tell you to keep it secret, not to trust anyone, or to stay on the phone."
    ),
    "gov_giftcards": Quote(
        "ftc-govimp",
        "No government agency will demand you wire money or pay with gift cards, cryptocurrency, or a payment app.",
    ),
    "gov_threat": Quote(
        "ftc-govimp", "The FTC will never ask you for money, threaten to arrest you, or promise you a prize."
    ),
    "gov_contact": Quote(
        "ftc-govimp",
        "Government agencies will never call, email, text, or message you on social media to ask for money or personal information.",
    ),
    "gov_info": Quote(
        "ftc-govimp",
        "The real FTC will never contact you and ask for money or information like your Social Security, bank account, or credit card number.",
    ),
    "photo_messaging": Quote(
        "ftc-photoid",
        "A real FTC employee won\u2019t contact you by text message or a messaging app like WhatsApp.",
    ),
    "photo_id": Quote(
        "ftc-photoid",
        "A real FTC employee won\u2019t text you a photo of their employee ID to \u201cverify\u201d their identity.",
    ),
    "photo_recovery": Quote(
        "ftc-photoid",
        "A real FTC employee won\u2019t claim to help you recover money you lost in a scam and ask you to pay them, move your money into an account they specify, or give them your financial information.",
    ),
    "photo_reverse": Quote("ftc-photoid", "try to cancel or reverse the transaction as soon as you can."),
    "btm_never": Quote(
        "ftc-btm",
        "Don\u2019t believe anyone who says you need to use a Bitcoin ATM, buy gift cards, or move money "
        "to protect it or fix a problem. Real businesses and government agencies will never do that "
        "\u2013 and anyone who asks is a scammer.",
    ),
    "dotgov_full": Quote(
        "dotgov", "This repository contains the official, full list of registered domains in the .gov zone."
    ),
    "dotgov_daily": Quote("dotgov", "Three files are updated daily (when there is activity):"),
    "dotgov_sld": Quote(
        "dotgov",
        'Each file lists the "second-level domains" (e.g., get.gov) that are registered in the .gov zone; they do not list every _hostname_ (e.g., manage.get.gov) in use in the .gov namespace.',
    ),
}

REPORT_CHANNEL = "ReportFraud.ftc.gov"
