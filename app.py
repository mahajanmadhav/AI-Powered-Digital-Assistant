from __future__ import annotations

import html
import pandas as pd
import streamlit as st

from analyzers import AnalysisResult, analyse_text, analyse_url
from database import initialise, recent_scans, save_scan, statistics
from qr_decoder import QRDecodeError, decode_qr_image, is_web_url
from styles import CUSTOM_CSS

st.set_page_config(page_title="Digital Security Assistant", page_icon="🛡", layout="wide")
initialise()
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def open_scan_page() -> None:
    st.session_state["navigation"] = "Scan & Analyse"


def status_tag(status: str) -> str:
    css = html.escape(status.lower().replace(" ", "-"))
    return f'<span class="tag {css}">{html.escape(status)}</span>'


def page_title(title: str, description: str, kicker: str = "") -> None:
    if kicker:
        st.markdown(f'<div class="page-kicker">{html.escape(kicker)}</div>', unsafe_allow_html=True)
    st.title(title)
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


with st.sidebar:
    st.markdown('<div class="brand"><div class="shield">◆</div><div><div class="brand-name">Digital Security<br>Assistant</div><div class="brand-sub">Local screening workspace</div></div></div>', unsafe_allow_html=True)
    page = st.radio("Navigation", ["Dashboard", "Scan & Analyse", "Scan History"], key="navigation", label_visibility="collapsed")


if page == "Dashboard":
    page_title("Digital Security Assistant", "Inspect suspicious links and messages. Understand potential warning signs before taking action.", "Overview")
    st.button("Start a scan", type="primary", on_click=open_scan_page)
    stats = statistics()
    metric_columns = st.columns(3)
    for column, label, value in zip(metric_columns, ("Total scans", "Potential threats", "No obvious warnings"), (stats["total"], stats["potential_threats"], stats["no_obvious"])):
        with column:
            st.markdown(f'<div class="metric"><div class="metric-label">{label}</div><div class="metric-value">{value}</div></div>', unsafe_allow_html=True)
    st.markdown('<div class="section-head"><h2>Recent activity</h2><span class="section-note">Stored on this device</span></div>', unsafe_allow_html=True)
    rows = recent_scans(6)
    if rows:
        frame = pd.DataFrame(rows).rename(columns={"input_type": "Input type", "content_preview": "Submitted content", "classification": "Assessment", "risk_score": "Risk score", "created_at": "Scan date & time"})
        st.dataframe(frame, use_container_width=True, hide_index=True)
    else:
        st.info("No completed scans yet. Your locally saved results will appear here after the first analysis.")
    st.markdown("<div class='section-head'><h2>Simple, evidence-first screening</h2></div><div class='workflow'><b>1. Submit an input</b> &nbsp; → &nbsp; <b>2. Inspect local warning signals</b> &nbsp; → &nbsp; <b>3. Review the recommendation</b></div>", unsafe_allow_html=True)

elif page == "Scan & Analyse":
    page_title("Scan & Analyse", "Review local warning signals before acting. This build does not use external APIs, reputation lookups, or a trained AI model.", "Security workspace")
    url_tab, sms_tab, email_tab, qr_tab = st.tabs(["URL Check", "SMS Check", "Email Check", "QR Code Check"])
    with url_tab:
        st.markdown('<div class="workspace">', unsafe_allow_html=True)
        with st.form("url_form"):
            url = st.text_input("Website address", placeholder="https://example.com/path")
            url_submit = st.form_submit_button("Inspect URL", type="primary")
        st.markdown('<div class="privacy">Local URL structure checks only. Submitted links are not opened or visited.</div></div>', unsafe_allow_html=True)
        if url_submit:
            try:
                result = analyse_url(url)
                save_scan("URL", url, result.classification, result.score)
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
                    save_scan(label, text, result.classification, result.score)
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
                    save_scan("QR URL", decoded_content, result.classification, result.score)
                    show_result(result, decoded_content, "QR URL")
                else:
                    st.info("This QR code contains plain text, not an HTTP(S) URL. URL risk analysis was not performed.")
            except QRDecodeError as error:
                st.error(str(error))
            except ValueError as error:
                show_unable_to_assess(str(error))
        st.markdown("</div>", unsafe_allow_html=True)

else:
    page_title("Scan History", "Browse locally stored completed screenings. Only a shortened preview is saved; review sensitive information with care.", "Local records")
    rows = recent_scans(100)
    if rows:
        raw = pd.DataFrame(rows)
        filter_columns = st.columns(2)
        with filter_columns[0]:
            selected_types = st.multiselect("Input type", sorted(raw["input_type"].unique()), default=sorted(raw["input_type"].unique()))
        with filter_columns[1]:
            selected_statuses = st.multiselect("Assessment", sorted(raw["classification"].unique()), default=sorted(raw["classification"].unique()))
        query = st.text_input("Search submitted content", placeholder="Filter saved previews")
        filtered = raw[raw["input_type"].isin(selected_types) & raw["classification"].isin(selected_statuses)]
        if query:
            filtered = filtered[filtered["content_preview"].str.contains(query, case=False, na=False, regex=False)]
        display = filtered.rename(columns={"input_type": "Input type", "content_preview": "Submitted content", "classification": "Assessment", "risk_score": "Risk score", "created_at": "Scan date & time"})
        st.dataframe(display, use_container_width=True, hide_index=True)
        st.caption(f"Showing {len(display)} of {len(raw)} saved scans.")
    else:
        st.info("No saved scans yet. Completed URL, SMS, and email screenings will be stored locally and appear here.")
