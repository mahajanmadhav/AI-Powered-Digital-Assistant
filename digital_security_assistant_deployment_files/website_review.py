"""Non-invasive, authorised website security-posture checks."""
from __future__ import annotations

import ssl
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

import certifi


class WebsiteReviewError(ValueError):
    """Raised for an invalid or unavailable review target."""


@dataclass
class WebsiteFinding:
    check: str
    status: str
    evidence: str
    recommendation: str


@dataclass
class WebsiteReview:
    requested_url: str
    final_url: str
    status_code: int
    findings: list[WebsiteFinding]


class _PageInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.form_actions: list[str] = []
        self.http_resources: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag.lower() == "form" and values.get("action"):
            self.form_actions.append(values["action"] or "")
        if tag.lower() in {"img", "script", "iframe", "link", "audio", "video", "source"}:
            resource = values.get("src") or values.get("href")
            if resource and resource.lower().startswith("http://"):
                self.http_resources.append(resource)


def _normalise_target(raw_url: str) -> str:
    target = raw_url.strip()
    if not target:
        raise WebsiteReviewError("Enter a website address to review.")
    if "://" not in target:
        target = f"https://{target}"
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise WebsiteReviewError("Enter a complete HTTP or HTTPS website address.")
    return target


def _header(headers: Mapping[str, str], name: str) -> str | None:
    return next((value for key, value in headers.items() if key.lower() == name.lower()), None)


def _inspect_html(html: str, base_url: str) -> tuple[list[str], list[str]]:
    parser = _PageInspector()
    parser.feed(html)
    form_actions = [urljoin(base_url, action) for action in parser.form_actions]
    return form_actions, parser.http_resources


def evaluate_response(
    requested_url: str,
    final_url: str,
    status_code: int,
    headers: Mapping[str, str],
    html: str,
    set_cookies: list[str] | None = None,
) -> WebsiteReview:
    """Evaluate an already-fetched response; kept separate for reliable local tests."""
    final_scheme = urlparse(final_url).scheme.lower()
    findings: list[WebsiteFinding] = []
    findings.append(WebsiteFinding(
        "Transport security",
        "Pass" if final_scheme == "https" else "Warning",
        f"Final reviewed address uses {final_scheme.upper()}.",
        "Use HTTPS for websites handling user data." if final_scheme != "https" else "HTTPS is in use; certificate and service availability are not verified by this review.",
    ))

    security_headers = {
        "Content-Security-Policy": "Add a Content-Security-Policy to restrict permitted content sources.",
        "X-Frame-Options": "Add X-Frame-Options or CSP frame-ancestors to reduce clickjacking risk.",
        "X-Content-Type-Options": "Set X-Content-Type-Options: nosniff.",
        "Referrer-Policy": "Set a Referrer-Policy appropriate to the application.",
        "Permissions-Policy": "Set a Permissions-Policy for browser capabilities not required by the site.",
    }
    for name, recommendation in security_headers.items():
        value = _header(headers, name)
        findings.append(WebsiteFinding(name, "Pass" if value else "Warning", value or "Header not present in the response.", recommendation))

    hsts = _header(headers, "Strict-Transport-Security")
    if final_scheme == "https":
        findings.append(WebsiteFinding("Strict-Transport-Security", "Pass" if hsts else "Warning", hsts or "Header not present in the HTTPS response.", "Add HSTS after HTTPS is correctly deployed."))
    else:
        findings.append(WebsiteFinding("Strict-Transport-Security", "Info", "Not evaluated because the reviewed response uses HTTP.", "Move the site to HTTPS before configuring HSTS."))

    for cookie in set_cookies or []:
        lower_cookie = cookie.lower()
        missing = [flag for flag in ("Secure", "HttpOnly", "SameSite") if flag.lower() not in lower_cookie]
        findings.append(WebsiteFinding(
            "Cookie attributes",
            "Warning" if missing else "Pass",
            f"Cookie: {cookie.split(';', 1)[0]}; missing: {', '.join(missing) if missing else 'none'}.",
            "Use Secure, HttpOnly and an appropriate SameSite attribute for session cookies.",
        ))

    form_actions, http_resources = _inspect_html(html, final_url)
    insecure_forms = [action for action in form_actions if urlparse(action).scheme == "http"]
    findings.append(WebsiteFinding(
        "Form submission security",
        "Warning" if insecure_forms else "Pass",
        f"HTTP form actions found: {', '.join(insecure_forms[:3]) if insecure_forms else 'none'}.",
        "Submit forms only to HTTPS endpoints.",
    ))
    if final_scheme == "https":
        findings.append(WebsiteFinding(
            "Mixed content",
            "Warning" if http_resources else "Pass",
            f"HTTP resources found: {', '.join(http_resources[:3]) if http_resources else 'none'}.",
            "Load page resources over HTTPS.",
        ))
    return WebsiteReview(requested_url, final_url, status_code, findings)


def review_website(raw_url: str, timeout: int = 8) -> WebsiteReview:
    """Fetch one public page normally; does not crawl, submit forms, or exploit targets."""
    target = _normalise_target(raw_url)
    request = Request(target, headers={"User-Agent": "Digital-Security-Assistant/1.0 (authorised passive review)"})
    trusted_context = ssl.create_default_context(cafile=certifi.where())
    try:
        response = urlopen(request, timeout=timeout, context=trusted_context)
    except HTTPError as error:
        response = error
    except (URLError, TimeoutError, ValueError) as error:
        detail = str(error)
        if "CERTIFICATE_VERIFY_FAILED" in detail:
            raise WebsiteReviewError(
                "The website certificate could not be verified by this device. The review was not completed because certificate verification remains enabled."
            ) from error
        raise WebsiteReviewError("The website could not be reached for review. Check the address and try again.") from error
    try:
        body = response.read(512_000).decode(response.headers.get_content_charset() or "utf-8", errors="replace")
        cookies = response.headers.get_all("Set-Cookie") or []
        return evaluate_response(target, response.geturl(), response.status, dict(response.headers.items()), body, cookies)
    finally:
        response.close()
