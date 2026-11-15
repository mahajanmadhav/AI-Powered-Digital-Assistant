"""Transparent, local baseline checks for the first evaluation build."""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class CheckResult:
    """A transparent result for one locally performed URL check."""

    label: str
    result: str
    detail: str
    detected: bool = False
    risk_points: int = 0


@dataclass
class RuleContribution:
    """One explainable text-screening signal and its contribution."""

    name: str
    evidence: str
    points: int


@dataclass
class AnalysisResult:
    score: int
    classification: str
    warnings: list[str]
    explanation: str
    recommendation: str
    checks: list[CheckResult] = field(default_factory=list)
    contributions: list[RuleContribution] = field(default_factory=list)


SUSPICIOUS_URL_WORDS = {
    "login", "verify", "verification", "secure", "account", "update", "wallet",
    "bank", "bonus", "prize", "gift", "payment", "invoice", "confirm", "reset",
}
TEXT_RULES: list[tuple[re.Pattern[str], str, int]] = [
    (re.compile(r"\b(urgent|immediately|within \d+ (hours?|minutes?)|final warning|act now)\b", re.I), "Pressure or urgent language", 9),
    (re.compile(r"\b(otp|one[- ]?time password|cvv|pin|password|login credentials?)\b", re.I), "Request for sensitive credentials", 20),
    (re.compile(r"\b(win|winner|prize|reward|lottery|free gift|congratulations)\b", re.I), "Prize or reward bait", 9),
    (re.compile(r"\b(pay|payment|transfer|upi|bank account|refund)\b", re.I), "Payment-related request", 13),
    (re.compile(r"\b(blocked|suspend(?:ed|sion)?|deactivat|legal action|police|penalty|permanent(?:ly)?\s+(?:lose|loss of)\s+access|loss\s+(?:of\s+)?access)\b", re.I), "Account restriction or loss-of-access threat", 14),
    (re.compile(r"\b(kyc|account verification|verify (?:your )?account|confirm (?:your )?account)\b", re.I), "KYC or account-verification request", 11),
]
URL_IN_TEXT_PATTERN = re.compile(r"https?://[^\s\]\)>\"']+", re.I)
URL_CONTRIBUTION_MAX = 16
EMAIL_GREETING_POINTS = 8


def _classification(warnings: list[str]) -> str:
    return "Potential threat detected" if warnings else "No obvious warning signs found"


def _recommendation(classification: str, score: int) -> str:
    if classification == "Potential threat detected":
        if score >= 50:
            return "Do not open the link or enter information. Verify the destination through an official channel before taking any action."
        return "Treat this carefully. Verify the sender or destination independently before taking any action or sharing information."
    return "Verify the sender or website independently before sharing sensitive information, entering credentials, or making a payment."


def analyse_url(raw_url: str) -> AnalysisResult:
    candidate = raw_url.strip()
    if not candidate or any(character.isspace() for character in candidate):
        raise ValueError("Enter a URL without spaces, for example https://google.com.")
    if "://" in candidate and not candidate.lower().startswith(("http://", "https://")):
        raise ValueError("Use a URL beginning with http:// or https://, or enter a domain such as google.com.")
    parsed = urlparse(candidate if "://" in candidate else f"https://{candidate}")
    host = (parsed.hostname or "").lower()
    if not host or "." not in host or host.startswith(".") or host.endswith("."):
        raise ValueError("Enter a complete website address, for example https://example.com.")

    checks: list[CheckResult] = [
        CheckResult("URL format", "Valid", "A complete domain and an accepted URL format were provided."),
    ]

    def add_check(label: str, detected: bool, detected_result: str, clear_result: str, detail: str, points: int) -> None:
        checks.append(CheckResult(label, detected_result if detected else clear_result, detail, detected, points if detected else 0))

    try:
        ipaddress.ip_address(host)
        ip_host = True
    except ValueError:
        ip_host = False
    add_check("IP-address host", ip_host, "Detected", "Not detected", "An IP address can hide the organisation operating a website.", 30)
    add_check("@ symbol", "@" in parsed.netloc, "Detected", "Not detected", "An @ symbol can disguise the actual destination.", 25)
    add_check("Subdomain pattern", not ip_host and host.count(".") >= 3, "Many subdomains detected", "No unusual subdomain pattern", "Long subdomain chains can place a familiar name before the real domain.", 12)
    add_check("Domain encoding", "--" in host or "xn--" in host, "Encoded or unusual label detected", "No encoded label detected", "Encoded or unusual labels can make a destination harder to inspect.", 18)
    add_check("URL length", len(candidate) > 100, "Unusually long", "Within the local length threshold", "Very long URLs can conceal meaningful parts of a destination.", 8)
    terms = sorted({word for word in SUSPICIOUS_URL_WORDS if word in f"{host}{parsed.path}".lower()})
    term_summary = ", ".join(terms[:4])
    add_check("Sensitive or lure-related terms", bool(terms), f"Detected: {term_summary}", "Not detected", "Terms related to accounts, payments, or prizes can appear in social-engineering lures.", min(22, len(terms) * 6))
    if parsed.scheme == "http":
        checks.append(CheckResult(
            "Connection scheme", "HTTP supplied by input",
            "HTTP does not encrypt the connection in transit; this alone does not prove a site is malicious.",
            detected=True, risk_points=8,
        ))
    elif candidate.lower().startswith("https://"):
        checks.append(CheckResult(
            "Connection scheme", "HTTPS supplied by input",
            "The input names HTTPS, but this application does not connect to the site or verify that HTTPS is available.",
        ))
    else:
        checks.append(CheckResult(
            "Connection scheme", "No scheme supplied; HTTPS assumed for parsing only",
            "HTTPS is assumed only for parsing this bare domain. The application does not verify that the website supports HTTPS or is reachable.",
        ))

    warnings = [
        check.label if check.label != "Sensitive or lure-related terms" else f"Contains sensitive or lure-related terms: {term_summary}"
        for check in checks if check.detected
    ]
    score = min(sum(check.risk_points for check in checks), 100)
    classification = _classification(warnings)
    return AnalysisResult(score, classification, warnings,
        "This is a local, rule-based URL screening that checks structure and common scam cues. It does not verify reputation, ownership, or whether a site is currently malicious.",
        _recommendation(classification, score), checks)


def _matched_evidence(pattern: re.Pattern[str], text: str) -> str:
    """Return distinct matched phrases without changing a rule's single contribution."""
    matches = list(dict.fromkeys(match.group(0) for match in pattern.finditer(text)))
    return ", ".join(matches[:4])


def _urls_in_text(text: str) -> list[str]:
    urls = [match.group(0).rstrip(".,!?;:") for match in URL_IN_TEXT_PATTERN.finditer(text)]
    return list(dict.fromkeys(url for url in urls if url))


def analyse_text(text: str, content_type: str) -> AnalysisResult:
    cleaned = text.strip()
    if len(cleaned) < 5:
        raise ValueError("Please enter enough message content to analyse.")
    # URL content is handled separately through analyse_url(), preventing its words from
    # also triggering SMS/email keyword rules.
    text_without_urls = URL_IN_TEXT_PATTERN.sub("", cleaned)
    contributions: list[RuleContribution] = []
    for pattern, label, points in TEXT_RULES:
        if pattern.search(text_without_urls):
            contributions.append(RuleContribution(label, _matched_evidence(pattern, text_without_urls), points))
    if content_type == "Email" and re.search(r"\b(dear customer|dear user|valued customer)\b", text_without_urls, re.I):
        greeting_pattern = re.compile(r"\b(dear customer|dear user|valued customer)\b", re.I)
        contributions.append(RuleContribution("Generic greeting rather than a named recipient", _matched_evidence(greeting_pattern, text_without_urls), EMAIL_GREETING_POINTS))

    url_analyses: list[tuple[str, AnalysisResult]] = []
    for url in _urls_in_text(cleaned):
        try:
            url_analyses.append((url, analyse_url(url)))
        except ValueError:
            # The text remains scannable even if a URL-shaped string is malformed.
            continue
    if url_analyses:
        url, highest_risk_url = max(url_analyses, key=lambda item: item[1].score)
        if highest_risk_url.score:
            points = min(URL_CONTRIBUTION_MAX, math.ceil(highest_risk_url.score / 4))
            evidence = f"{url} — URL score {highest_risk_url.score}/100; {', '.join(highest_risk_url.warnings)}"
            contributions.append(RuleContribution("Risk indicators in embedded URL", evidence, points))

    warnings = [contribution.name for contribution in contributions]
    score = min(sum(contribution.points for contribution in contributions), 100)
    classification = _classification(warnings)
    noun = "email" if content_type == "Email" else "SMS"
    return AnalysisResult(score, classification, warnings,
        f"This preliminary {noun} assessment uses transparent keyword and pattern rules. It is not a trained AI or NLP model and may miss context, spoofing, or new scam tactics.",
        _recommendation(classification, score), contributions=contributions)
