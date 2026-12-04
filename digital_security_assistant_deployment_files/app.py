from __future__ import annotations

import html
import pandas as pd
import streamlit as st

from analyzers import AnalysisResult, analyse_text, analyse_url
from database import admin_exists, authenticate_with_status, bootstrap_admin, create_user, get_user, initialise, list_users, recent_scans, save_scan, statistics
from qr_decoder import QRDecodeError, decode_qr_image, is_web_url
from styles import CUSTOM_CSS
from website_review import WebsiteReview, WebsiteReviewError, review_website

st.set_page_config(page_title="Digital Security Assistant", page_icon="🛡", layout="wide")
initialise()


def _bootstrap_admin_from_secrets() -> None:
    """Cloud deployment can define the initial administrator outside source code."""
    if admin_exists():
        return
    try:
        username = st.secrets.get("admin_username")
        password = st.secrets.get("admin_password")
    except FileNotFoundError:
        return
    if username and password:
        bootstrap_admin(str(username), str(password))


_bootstrap_admin_from_secrets()
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def _sign_in(user: dict) -> None:
    st.session_state["auth_user_id"] = user["id"]


def _render_authentication() -> None:
    st.markdown('<div class="page-kicker">Account access</div>', unsafe_allow_html=True)
    st.title("Digital Security Assistant")
    st.markdown('<p class="lead">Sign in to keep your scan history private. Administrator accounts can review overall activity.</p>', unsafe_allow_html=True)
    if not admin_exists():
        st.markdown("### Create the administrator account")
        st.caption("This setup is shown only until the first administrator account is created.")
        with st.form("admin_setup_form"):
            username = st.text_input("Administrator username")
            password = st.text_input("Administrator password", type="password")
            submitted = st.form_submit_button("Create administrator account", type="primary")
        if submitted:
            try:
                _sign_in(create_user(username, password, role="admin"))
                st.rerun()
            except ValueError as error:
                st.error(str(error))
        return

    sign_in_tab, register_tab = st.tabs(["Sign in", "Create user account"])
    with sign_in_tab:
        with st.form("sign_in_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign in", type="primary")
        if submitted:
            user, message = authenticate_with_status(username, password)
            if user:
                _sign_in(user)
                st.rerun()
            else:
                st.error(message)
    with register_tab:
        st.caption("New accounts are standard user accounts. Only the administrator can view all activity.")
        with st.form("register_form"):
            username = st.text_input("Choose a username")
            password = st.text_input("Choose a password", type="password")
            submitted = st.form_submit_button("Create account")
        if submitted:
            try:
                _sign_in(create_user(username, password))
                st.rerun()
            except ValueError as error:
                st.error(str(error))


authenticated_user = get_user(st.session_state.get("auth_user_id", -1))
if not authenticated_user:
    st.session_state.pop("auth_user_id", None)
    _render_authentication()
    st.stop()

is_admin = authenticated_user["role"] == "admin"
history_scope = None if is_admin else authenticated_user["id"]


def open_scan_page() -> None:
    st.session_state["navigation"] = "Scan & Analyse"


def status_tag(status: str) -> str:
    css = html.escape(status.lower().replace(" ", "-"))
    return f'<span class="tag {css}">{html.escape(status)}</span>'


def page_title(title: str, description: str, kicker: str = "") -> None:
    if kicker:
        st.markdown(f'<div class="page-kicker">{html.escape(kicker)}</div>', unsafe_allow_html=True)
    st.title(title)
    if description:
        st.markdown(f'<p class="lead">{html.escape(description)}</p>', unsafe_allow_html=True)


def signal_detail(signal: str) -> str:
    explanations = {
        "IP-address host": "A direct IP address can hide the organisation operating a website.",
        "@ symbol": "An @ symbol can make a URL look like it belongs to a different destination.",
        "Subdomain pattern": "Long chains of subdomains can be used to place a familiar name before the real domain.",
        "Domain encoding": "Encoded or unusual labels can make the destination harder to inspect.",
        "URL length": "Very long URLs can conceal meaningful parts of the destination.",
        "Connection scheme": "HTTP does not encrypt the connection in transit; it is not proof that a site is malicious.",
        "Uses an IP address": "A direct IP address can hide the organisation operating a website.",
        "Contains an @ symbol": "An @ symbol can make a URL look like it belongs to a different destination.",
        "Uses many subdomains": "Long chains of subdomains can be used to place a familiar name before the real domain.",
        "encoded or unusually formatted": "Encoded or unusual labels can make the destination harder to inspect.",
        "Unusually long URL": "Very long URLs can conceal meaningful parts of the destination.",
        "sensitive or lure-related": "Terms related to accounts, payments, or prizes are commonly used in social-engineering lures.",
        "Uses HTTP": "HTTP does not encrypt the connection in transit; it is not proof that a site is malicious.",
        "Pressure or urgent": "Pressure can reduce the time a recipient has to verify a request.",
        "sensitive credentials": "Legitimate organisations should not ask for passwords, PINs, CVVs, or OTPs through unexpected messages.",
        "Prize or reward": "Unexpected rewards are a common way to persuade recipients to act quickly.",
        "Payment-related": "Confirm payment requests through a trusted, independent channel.",
        "Threat or account": "Threatening language can be used to prompt an immediate response.",
        "Contains a web link": "A link deserves independent verification before it is opened.",
        "Generic greeting": "Generic greetings can be a sign of bulk outreach, though they are not proof of a scam.",
    }
    return next((detail for fragment, detail in explanations.items() if fragment in signal), "This local rule matched a pattern worth reviewing; it is not proof of malicious intent.")


def show_result(result: AnalysisResult, submitted: str, input_type: str) -> None:
    st.markdown('<section class="assessment"><div class="assessment-label">Overall assessment</div>', unsafe_allow_html=True)
    left, right = st.columns([2.1, 1])
    with left:
        st.markdown(f'<div class="assessment-title">{status_tag(result.classification)}</div>', unsafe_allow_html=True)
        conclusion = "One or more warning signs matched the submitted content." if result.warnings else "The checks performed did not find a matching warning pattern."
        st.write(conclusion)
    with right:
        st.markdown(f'<div class="score">{result.score} / 100</div><div class="assessment-label">Rule-based risk score</div>', unsafe_allow_html=True)
    st.markdown("</section><h3>What we found</h3>", unsafe_allow_html=True)
    if result.warnings:
        if result.contributions:
            for contribution in result.contributions:
                st.markdown(
                    f'<div class="finding"><div class="finding-title">{html.escape(contribution.name)} — +{contribution.points} points</div>'
                    f'<div class="finding-detail">Matched: {html.escape(contribution.evidence)}</div></div>',
                    unsafe_allow_html=True,
                )
        else:
            for signal in result.warnings:
                st.markdown(f'<div class="finding"><div class="finding-title">{html.escape(signal)}</div><div class="finding-detail">{html.escape(signal_detail(signal))}</div></div>', unsafe_allow_html=True)
    else:
        st.write("No matching warning patterns were found in the checks performed.")
    if result.checks:
        st.markdown("### Checks performed")
        for check in result.checks:
            st.markdown(
                f'<div class="finding"><div class="finding-title">{html.escape(check.label)} — {html.escape(check.result)}</div>'
                f'<div class="finding-detail">{html.escape(check.detail)}</div></div>',
                unsafe_allow_html=True,
            )
    st.markdown("### Recommended action")
    st.markdown(f'<div class="recommendation">{html.escape(result.recommendation)}</div>', unsafe_allow_html=True)
    with st.expander("How this assessment works"):
        st.write("This build uses local pattern-based checks. It does not consult live threat-reputation services or use a trained machine-learning model.")
        st.caption(result.explanation)
    with st.expander("Submitted content"):
        st.code(submitted, language=None)


def show_unable_to_assess(message: str) -> None:
    st.markdown('<section class="assessment"><div class="assessment-label">Assessment</div><div class="assessment-title">' + status_tag("Unable to complete assessment") + '</div>', unsafe_allow_html=True)
    st.write(message)
    st.markdown("</section><h3>Recommended action</h3>", unsafe_allow_html=True)
    st.markdown('<div class="recommendation">Check the input format and try again. Do not share sensitive information or make a payment until you can verify the sender or website independently.</div>', unsafe_allow_html=True)


def show_website_review(review: WebsiteReview) -> None:
    st.markdown('<section class="assessment"><div class="assessment-label">Authorised website review</div>', unsafe_allow_html=True)
    st.markdown(f'<div class="assessment-title">Response received: {review.status_code}</div>', unsafe_allow_html=True)
    st.caption(f"Reviewed address: {review.final_url}")
    st.markdown("</section><h3>Configuration findings</h3>", unsafe_allow_html=True)
    for finding in review.findings:
        st.markdown(
            f'<div class="finding"><div class="finding-title">{html.escape(finding.check)} — {html.escape(finding.status)}</div>'
            f'<div class="finding-detail">Evidence: {html.escape(finding.evidence)}<br>Recommendation: {html.escape(finding.recommendation)}</div></div>',
            unsafe_allow_html=True,
        )
    with st.expander("Scope and limitations"):
        st.write("This is a passive configuration review of one fetched page. It does not crawl the site, submit forms, test passwords, exploit vulnerabilities, or prove that a website is secure or exploitable.")


def show_website_review_error(message: str) -> None:
    st.markdown('<section class="assessment"><div class="assessment-label">Website review</div><div class="assessment-title">Unable to complete review</div>', unsafe_allow_html=True)
    st.write(message)
    st.markdown("</section>", unsafe_allow_html=True)


with st.sidebar:
    st.markdown('<div class="brand"><div class="shield">◆</div><div><div class="brand-name">Digital Security<br>Assistant</div><div class="brand-sub">Local screening workspace</div></div></div>', unsafe_allow_html=True)
    st.caption(f"Signed in as **{html.escape(authenticated_user['username'])}** · {authenticated_user['role'].title()}")
    page = st.radio("Navigation", ["Dashboard", "Scan & Analyse", "Scan History"], key="navigation", label_visibility="collapsed")
    if st.button("Log out", width="stretch"):
        st.session_state.pop("auth_user_id", None)
        st.rerun()


if page == "Dashboard":
    dashboard_title = "Administrator Dashboard" if is_admin else "Digital Security Assistant"
    dashboard_description = "Review all registered-account activity and overall screening results." if is_admin else "Inspect suspicious links and messages. Your scan history is visible only to your account."
    page_title(dashboard_title, dashboard_description, "Overview")
    st.button("Start a scan", type="primary", on_click=open_scan_page)
    stats = statistics(history_scope)
    metric_columns = st.columns(3)
    for column, label, value in zip(metric_columns, ("Total scans", "Potential threats", "No obvious warnings"), (stats["total"], stats["potential_threats"], stats["no_obvious"])):
        with column:
            st.markdown(f'<div class="metric"><div class="metric-label">{label}</div><div class="metric-value">{value}</div></div>', unsafe_allow_html=True)
    st.markdown('<div class="section-head"><h2>Recent activity</h2><span class="section-note">Stored on this device</span></div>', unsafe_allow_html=True)
    rows = recent_scans(6, history_scope)
    if rows:
        frame = pd.DataFrame(rows).drop(columns=["user_id"])
        if not is_admin:
            frame = frame.drop(columns=["username"])
        frame = frame.rename(columns={"username": "Account", "input_type": "Input type", "content_preview": "Submitted content", "classification": "Assessment", "risk_score": "Risk score", "created_at": "Scan date & time"})
        st.dataframe(frame, width="stretch", hide_index=True)
    else:
        st.info("No completed scans yet. Your locally saved results will appear here after the first analysis.")
    st.markdown("<div class='section-head'><h2>Simple, evidence-first screening</h2></div><div class='workflow'><b>1. Submit an input</b> &nbsp; → &nbsp; <b>2. Inspect local warning signals</b> &nbsp; → &nbsp; <b>3. Review the recommendation</b></div>", unsafe_allow_html=True)
    if is_admin:
        st.markdown("### Registered accounts")
        account_frame = pd.DataFrame(list_users()).rename(columns={"username": "Username", "role": "Role", "created_at": "Created at"}).drop(columns=["id"])
        st.dataframe(account_frame, width="stretch", hide_index=True)

elif page == "Scan & Analyse":
    page_title("Scan & Analyse", "", "Security workspace")
    url_tab, sms_tab, email_tab, qr_tab, website_tab = st.tabs(["URL Check", "SMS Check", "Email Check", "QR Code Check", "Website Review"])
    with url_tab:
        st.markdown('<div class="workspace">', unsafe_allow_html=True)
        with st.form("url_form"):
            url = st.text_input("Website address", placeholder="https://example.com/path")
            url_submit = st.form_submit_button("Inspect URL", type="primary")
        st.markdown('<div class="privacy">Local URL structure checks only. Submitted links are not opened or visited.</div></div>', unsafe_allow_html=True)
        if url_submit:
            try:
                result = analyse_url(url)
                save_scan("URL", url, result.classification, result.score, authenticated_user["id"])
                show_result(result, url, "URL")
            except ValueError as error:
                show_unable_to_assess(str(error))
    for tab, label, key, height in ((sms_tab, "SMS", "sms", 170), (email_tab, "Email", "email", 200)):
        with tab:
            st.markdown('<div class="workspace">', unsafe_allow_html=True)
            with st.form(f"{key}_form"):
                text = st.text_area(f"Paste {label} content", height=height, placeholder=f"Paste the {label.lower()} text here…")
                text_submit = st.form_submit_button(f"Inspect {label}", type="primary")
            st.markdown('<div class="privacy">Content is checked using local pattern rules. Avoid entering passwords, OTPs, PINs, or other sensitive data.</div></div>', unsafe_allow_html=True)
            if text_submit:
                try:
                    result = analyse_text(text, label)
                    save_scan(label, text, result.classification, result.score, authenticated_user["id"])
                    show_result(result, text, label)
                except ValueError as error:
                    show_unable_to_assess(str(error))
    with qr_tab:
        st.markdown('<div class="workspace">', unsafe_allow_html=True)
        qr_image = st.file_uploader("Upload a QR-code image", type=["png", "jpg", "jpeg"], help="The image is decoded locally. Decoded links are never opened.")
        if qr_image and st.button("Decode QR code", type="primary"):
            try:
                decoded_content = decode_qr_image(qr_image.getvalue())
                st.markdown("### Decoded content")
                st.code(decoded_content, language=None)
                if is_web_url(decoded_content):
                    st.caption("This decoded URL was not opened. It is being screened using the existing local URL checks.")
                    result = analyse_url(decoded_content)
                    save_scan("QR URL", decoded_content, result.classification, result.score, authenticated_user["id"])
                    show_result(result, decoded_content, "QR URL")
                else:
                    st.info("This QR code contains plain text, not an HTTP(S) URL. URL risk analysis was not performed.")
            except QRDecodeError as error:
                st.error(str(error))
            except ValueError as error:
                show_unable_to_assess(str(error))
        st.markdown("</div>", unsafe_allow_html=True)
    with website_tab:
        st.markdown('<div class="workspace">', unsafe_allow_html=True)
        st.markdown("### Authorised Website Security Review")
        st.write("A passive review of one page's transport, headers, cookies, forms and mixed-content references. It does not exploit or crawl websites.")
        website_url = st.text_input("Website address", placeholder="http://localhost:8000", key="website_review_url")
        permission_confirmed = st.checkbox("I own this website or have permission to review it.", key="website_review_permission")
        if st.button("Review website configuration", type="primary", disabled=not permission_confirmed):
            try:
                show_website_review(review_website(website_url))
            except WebsiteReviewError as error:
                show_website_review_error(str(error))
        st.markdown("</div>", unsafe_allow_html=True)

else:
    history_title = "All Scan History" if is_admin else "My Scan History"
    history_description = "View activity from all accounts, including legacy test records." if is_admin else "Browse only your completed screenings. Only a shortened preview is saved."
    page_title(history_title, history_description, "Local records")
    rows = recent_scans(100, history_scope)
    if rows:
        raw = pd.DataFrame(rows)
        filter_columns = st.columns(2)
        with filter_columns[0]:
            selected_types = st.multiselect("Input type", sorted(raw["input_type"].unique()), default=sorted(raw["input_type"].unique()))
        with filter_columns[1]:
            selected_statuses = st.multiselect("Assessment", sorted(raw["classification"].unique()), default=sorted(raw["classification"].unique()))
        if is_admin:
            selected_accounts = st.multiselect("Account", sorted(raw["username"].unique()), default=sorted(raw["username"].unique()))
        query = st.text_input("Search submitted content", placeholder="Filter saved previews")
        filtered = raw[raw["input_type"].isin(selected_types) & raw["classification"].isin(selected_statuses)]
        if is_admin:
            filtered = filtered[filtered["username"].isin(selected_accounts)]
        if query:
            filtered = filtered[filtered["content_preview"].str.contains(query, case=False, na=False, regex=False)]
        display = filtered.drop(columns=["user_id"])
        if not is_admin:
            display = display.drop(columns=["username"])
        display = display.rename(columns={"username": "Account", "input_type": "Input type", "content_preview": "Submitted content", "classification": "Assessment", "risk_score": "Risk score", "created_at": "Scan date & time"})
        st.dataframe(display, width="stretch", hide_index=True)
        st.caption(f"Showing {len(display)} of {len(raw)} saved scans.")
    else:
        st.info("No saved scans yet. Completed URL, SMS, and email screenings will be stored locally and appear here.")
