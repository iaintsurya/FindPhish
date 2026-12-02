"""The FindPhish web app.

Run from the project root:
    streamlit run app/app.py

The app uses the same checking code as the command line tool, so both give
the same answer for the same link. Nothing here opens a link either.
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
from findphish.core.inspection import inspect as make_inspection  # noqa: E402
from findphish.core.inspection import verdict_note  # noqa: E402
from findphish.core.message import analyse_message  # noqa: E402
from findphish.core.results import Verdict  # noqa: E402

st.set_page_config(page_title="FindPhish", page_icon="🔎", layout="centered")

TITLE = {
    Verdict.PHISHING: ("🔴", "This link looks like a phishing page"),
    Verdict.SUSPICIOUS: ("🟠", "Something about this link looks off"),
    Verdict.SAFE: ("🟢", "No sign of phishing was found"),
    Verdict.INVALID: ("⚪", "This link could not be checked"),
    Verdict.UNKNOWN: ("⚪", "This link could not be checked"),
}


@st.cache_resource
def get_scanner():
    """One scanner for the whole session, so the model is loaded once."""
    return Scanner(build_settings())


def read_qr(image_bytes):
    """Pull a link out of an uploaded QR code picture."""
    from findphish.services.qr import read_qr_from_bytes

    return read_qr_from_bytes(image_bytes)


def show_sources(result):
    """Show what each intelligence source had to say."""
    rows = []
    for stage in result.stages:
        rows.append({
            "check": stage.name,
            "result": stage.detail or stage.state,
            "state": stage.state,
        })
    if rows:
        st.dataframe(rows, use_container_width=True, hide_index=True)
    if result.unavailable_checks:
        st.caption("Could not be checked: " + ", ".join(result.unavailable_checks)
                   + ". A low score is not the same as a link being safe.")


def show_explanation(url):
    """Show the reasons behind the verdict."""
    from findphish.core.features import FEATURE_NAMES
    from findphish.services.explanations import explain as make_explanation

    frame = feature_frame([url])
    explanation = make_explanation(get_scanner().model, frame, FEATURE_NAMES)
    if explanation.error:
        st.caption(explanation.error)
        return
    st.dataframe(
        [{"feature": item.feature,
          "value": item.value,
          "pull": round(item.contribution, 4),
          "direction": "raises the risk" if item.contribution > 0
                       else "lowers the risk"}
         for item in explanation.contributions],
        use_container_width=True, hide_index=True)


def show_result(result):
    """Show one result."""
    icon, title = TITLE.get(result.verdict, ("⚪", "This link could not be checked"))

    st.markdown(f"### {icon} {title}")
    if result.model_score is not None:
        st.progress(result.model_score)
        st.write(f"**Model score: {result.model_score:.1%}**")
        st.caption("This is what the model thinks, not a real world chance. "
                   "The model was never trained on a probability of being "
                   "phishing.")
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

    with st.expander("What each source said"):
        show_sources(result)

    with st.expander("What the model weighed up"):
        show_explanation(result.redirected_to or result.url)

    for warning in result.warnings:
        st.warning(warning)


def show_inspection(result):
    """Show the full inspection of a link."""
    inspection = make_inspection(result, model=get_scanner().model)
    anatomy = inspection.anatomy

    st.markdown("### What is inside the link")
    rows = [
        {"part": "scheme", "value": anatomy.scheme or "(none)"},
        {"part": "host", "value": anatomy.host_as_written or "(none)"},
        {"part": "domain that owns it",
         "value": anatomy.registrable_domain or "(none)"},
        {"part": "labels before it",
         "value": ".".join(anatomy.subdomains) if anatomy.subdomains else "(none)"},
        {"part": "path", "value": anatomy.path or "(none)"},
        {"part": "parameters",
         "value": ", ".join(name for name, _ in anatomy.query_parameters)
                  or "(none)"},
    ]
    if anatomy.unicode_host and anatomy.unicode_host != anatomy.host:
        rows.insert(2, {"part": "host in unicode", "value": anatomy.unicode_host})
    st.dataframe(rows, use_container_width=True, hide_index=True)

    if inspection.findings:
        st.markdown("### What looks odd")
        for finding in inspection.findings:
            st.markdown(f"**{finding.title}**")
            st.caption(finding.detail)

    st.markdown("### The evidence")
    st.dataframe([{"check": item.check, "result": item.detail,
                   "source": item.source}
                  for item in inspection.evidence],
                 use_container_width=True, hide_index=True)
    st.caption(verdict_note(inspection))


st.title("🔎 FindPhish")
st.write("Check a link before you click it. Paste the link, scan a QR code, "
         "or look at a message you were sent.")

tabs = st.tabs(["Paste a link", "Scan a QR code", "Look at a message",
                "Take a link apart", "About your privacy"])

with tabs[0]:
    url_input = st.text_input("Link to check", placeholder="https://example.com/login")
    if st.button("Check this link", key="check_link"):
        if not url_input.strip():
            st.warning("Paste a link first.")
        else:
            show_result(get_scanner().scan(url_input.strip()))

with tabs[1]:
    upload = st.file_uploader("Upload a picture of the QR code",
                              type=["png", "jpg", "jpeg", "webp"])
    if upload is not None:
        st.image(upload, caption="Uploaded QR code")
        found = read_qr(upload.getvalue())
        if not found.ok:
            st.error(found.error)
        else:
            st.success(f"The QR code points to: {found.content}")
            show_result(get_scanner().scan(found.content))

with tabs[2]:
    pasted = st.text_area("Paste the message you were sent", height=200,
                          placeholder="Paste the whole message here.")
    if st.button("Look at this message", key="check_message"):
        if not pasted.strip():
            st.warning("Paste a message first.")
        else:
            analysis = analyse_message(pasted)
            st.caption(f"{analysis.words} words, "
                       f"{len(analysis.links)} links.")
            if not analysis.links:
                st.info("There are no links in this message.")
            for url in analysis.links:
                st.markdown(f"**{url}**")
                show_result(get_scanner().scan(url))
            if analysis.signals:
                st.markdown("### What the wording is doing")
                st.dataframe([{"what it does": signal.category,
                               "the words": signal.phrase,
                               "how often": signal.count}
                              for signal in analysis.signals],
                             use_container_width=True, hide_index=True)
            st.caption(analysis.note)

with tabs[3]:
    anatomy_input = st.text_input("Link to take apart",
                                   placeholder="https://example.com/login",
                                   key="anatomy")
    if st.button("Take it apart", key="check_anatomy"):
        if not anatomy_input.strip():
            st.warning("Paste a link first.")
        else:
            result = get_scanner().scan(anatomy_input.strip())
            if result.verdict is Verdict.INVALID:
                st.error(result.invalid_reason)
            else:
                show_inspection(result)

with tabs[4]:
    st.markdown("""
### What stays on your machine

- The link itself, and everything FindPhish works out from its text.
- The model that scores the link.
- The answers that have already been saved, such as the age of a domain
  that was looked up before.
- Any QR code picture you upload.
- Any message you paste. It is read and then forgotten. Nothing is
  written down and nothing is sent anywhere.

### What can leave your machine

Only these pieces, and only when the live checks are turned on:

| Check | What is sent | Who receives it |
| --- | --- | --- |
| Live phishing lists | nothing about your link, the whole list is downloaded | CERT.PL and OpenPhish |
| Domain age | the domain name only | the registry that owns that domain |
| Passive DNS | the domain name only | the passive DNS provider |
| Shortened links | the shortened link | the shortening service, only for known shorteners |

The whole link is never sent. Only the domain name is, and only for the
checks above. There is no analytics and no telemetry of any kind.

### Offline mode

Turn the offline mode on and nothing is sent anywhere at all. The link is
still parsed, scored and explained, and answers that were saved earlier
are still used.
""")
    st.caption("The offline switch is on the command line with "
               "`--offline`. The web app always works with the live checks "
               "turned on, because that is the point of a web app. Nothing "
               "you type is ever stored.")

st.divider()
st.caption("FindPhish looks at the text of a link and at what other people "
           "have reported about the domain. It never opens the page and "
           "never asks for your passwords. Treat a warning as a reason to "
           "stop, not as a certainty, and treat a clean result as "
           "\"nothing was found\", not as a promise.")
