"""The FindPhish web app.

Run from the project root:
    streamlit run app/app.py

The app uses the same checking code as the command line tool, so both give
the same answer for the same link.
"""
from __future__ import annotations

import os
import sys

import streamlit as st

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.core.config import build_settings  # noqa: E402
from findphish.core.inference import Scanner, feature_frame  # noqa: E402
from findphish.core.results import Verdict  # noqa: E402

st.set_page_config(page_title="FindPhish", page_icon="🔎", layout="centered")

TITLE = {
    Verdict.PHISHING: ("🔴", "This link looks like a phishing page"),
    Verdict.SUSPICIOUS: ("🟠", "Something about this link looks off"),
    Verdict.SAFE: ("🟢", "No signs of phishing were found"),
    Verdict.INVALID: ("⚠️", "This link could not be checked"),
    Verdict.UNKNOWN: ("⚠️", "This link could not be checked"),
}


@st.cache_resource
def get_scanner():
    """One scanner for the whole session, so the model is loaded once."""
    return Scanner(build_settings())


def read_qr(image_bytes):
    """Pull a link out of an uploaded QR code picture."""
    from findphish.services.qr import read_qr_from_bytes

    return read_qr_from_bytes(image_bytes)


def show(result):
    """Show one result."""
    icon, title = TITLE.get(result.verdict, ("⚠️", "This link could not be checked"))

    st.markdown(f"### {icon} {title}")
    if result.model_score is not None:
        st.progress(result.model_score)
        st.write(f"**Model score: {result.model_score:.1%}**")
    st.info(result.advice)

    columns = st.columns(3)
    columns[0].metric("Live lists", result.feed_state.value.replace("_", " "))
    if result.domain_age_days is not None:
        columns[1].metric("Domain age", f"{result.domain_age_days} days")
    else:
        columns[1].metric("Domain age", "unknown")
    if result.pdns_age_days is not None:
        columns[2].metric("Passive DNS", f"{result.pdns_age_days} days")
    else:
        columns[2].metric("Passive DNS", "unknown")

    if result.redirected_to:
        st.caption(f"The shortened link goes to {result.redirected_to}")

    with st.expander("Why this verdict?"):
        from findphish.core.features import FEATURE_NAMES
        from findphish.services.explanations import explain as make_explanation

        working = result.redirected_to or result.url
        frame = feature_frame([working])
        explanation = make_explanation(get_scanner().model, frame, FEATURE_NAMES)
        if explanation.error:
            st.write(explanation.error)
        else:
            st.dataframe(
                [{"feature": item.feature,
                  "value": item.value,
                  "pull": round(item.contribution, 4)}
                 for item in explanation.contributions],
                use_container_width=True,
                hide_index=True)

    for warning in result.warnings:
        st.warning(warning)


st.title("🔎 FindPhish")
st.write("Check a link before you click it. Paste the link, or upload a picture "
         "of a QR code to catch the ones that arrive as a picture.")

tab_link, tab_qr = st.tabs(["Paste a link", "Scan a QR code"])

with tab_link:
    url_input = st.text_input("Link to check", placeholder="https://example.com/login")
    if st.button("Check this link", key="check_link"):
        if not url_input.strip():
            st.warning("Paste a link first.")
        else:
            show(get_scanner().scan(url_input.strip()))

with tab_qr:
    upload = st.file_uploader("Upload a picture of the QR code",
                              type=["png", "jpg", "jpeg", "webp"])
    if upload is not None:
        st.image(upload, caption="Uploaded QR code")
        found = read_qr(upload.getvalue())
        if not found.ok:
            st.error(found.error)
        else:
            st.success(f"The QR code points to: {found.content}")
            show(get_scanner().scan(found.content))

st.divider()
st.caption("FindPhish looks at the text of a link and at what other people have "
           "reported about the domain. It never opens the page and never asks "
           "for your passwords. Treat a warning as a reason to stop, not as a "
           "certainty.")
