"""FindPhish web app.

Run from the project root:
    streamlit run app/app.py
"""
import os
import sys

import joblib
import pandas as pd
import streamlit as st

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src'))
from features import FEATURE_NAMES, build_features  # noqa: E402
from live_check import check_url  # noqa: E402

st.set_page_config(page_title='FindPhish', page_icon='🔎',
                   layout='centered')

MODEL_PATH = os.path.join(ROOT, 'model.pkl')


@st.cache_resource
def load_model():
    if not os.path.exists(MODEL_PATH):
        st.error('The model has not been trained yet. Run:\n\n'
                 '```\npython src/build_dataset.py\npython src/train_model.py\n```')
        st.stop()
    return joblib.load(MODEL_PATH)


def read_qr(image_bytes):
    """Pull a link out of an uploaded QR code picture."""
    import cv2
    import numpy as np

    array = np.frombuffer(image_bytes, dtype=np.uint8)
    picture = cv2.imdecode(array, cv2.IMREAD_COLOR)
    if picture is None:
        return None
    detector = cv2.QRCodeDetector()
    data, points, _ = detector.detectAndDecode(picture)
    if data:
        return data
    # a QR code inside a photo is sometimes too small or too blurry, so try
    # again after enlarging and greyscaling the picture
    grey = cv2.cvtColor(picture, cv2.COLOR_BGR2GRAY)
    grey = cv2.resize(grey, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    data, points, _ = detector.detectAndDecode(grey)
    return data or None


def verdict(probability):
    if probability >= 0.75:
        return 'Phishing', '🔴', 'Do not open this link. It looks like an attack page.'
    if probability >= 0.45:
        return 'Suspicious', '🟠', 'Some parts of this link look off. Be careful with it.'
    return 'Likely safe', '🟢', 'No phishing signs were found in this link.'


def score(url, qr_source='none'):
    model = load_model()

    # Look up the age of a domain the tool has never seen before. A domain
    # registered last week is worth knowing about.
    try:
        from domain_age import get_age
        from features import get_host, registrable_domain, SHARED_HOSTING
        host = get_host(url)
        if host and not any(host == p or host.endswith('.' + p)
                            for p in SHARED_HOSTING):
            get_age(registrable_domain(host))
    except Exception:
        pass

    features = build_features(url, qr_source)
    row = pd.DataFrame([[features[name] for name in FEATURE_NAMES]],
                       columns=FEATURE_NAMES)
    probability = float(model.predict_proba(row)[0][1])

    # second stage: check the domain against the live phishing list
    listed = False
    reason = 'the live list was not checked'
    try:
        result = check_url(url)
        listed = bool(result.get('listed'))
        reason = result.get('reason', reason)
    except Exception:
        reason = 'the live list could not be reached'
    if listed:
        probability = max(probability, 0.99)

    age_text = 'unknown'
    if features['domain_age_known']:
        from domain_age import age_in_days
        days = age_in_days(features['domain_age_log'])
        if days is not None:
            age_text = f'registered {days} days ago'

    return probability, features, row, listed, reason, age_text


def shap_chart(url, features, row):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import shap

    model = load_model()
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(row)
    if isinstance(shap_values, list):
        shap_values = shap_values[0]
    base = explainer.expected_value
    if isinstance(base, list):
        base = base[0]

    figure, axis = plt.subplots()
    shap.waterfall_plot(shap.Explanation(values=shap_values[0],
                                         base_values=base,
                                         data=row.iloc[0].values,
                                         feature_names=FEATURE_NAMES),
                        show=False)
    plt.tight_layout()
    return figure


st.title('🔎 FindPhish')
st.write('Check a link before you click it. Paste the link, or upload a picture '
         'of a QR code to catch "quishing" attacks.')

tab_link, tab_qr = st.tabs(['Paste a link', 'Scan a QR code'])

with tab_link:
    url_input = st.text_input('Link to check', placeholder='https://example.com/login')
    if st.button('Check this link', key='check_link'):
        if not url_input.strip():
            st.warning('Paste a link first.')
        else:
            probability, features, row, listed, reason, age_text = score(url_input.strip())
            name, icon, advice = verdict(probability)
            if listed and name != 'Phishing':
                name, icon = 'Phishing', '🔴'
                advice = 'This domain is on a live phishing list. Do not open it.'
            st.markdown(f'### {icon} {name}')
            st.progress(probability)
            st.write(f'**Risk score: {probability:.1%}**')
            st.info(advice)
            st.caption(f'Live phishing list: {reason}  |  Domain age: {age_text}')
            with st.expander('Why this verdict?'):
                st.pyplot(shap_chart(url_input.strip(), features, row))

with tab_qr:
    upload = st.file_uploader('Upload a picture of the QR code',
                              type=['png', 'jpg', 'jpeg', 'webp'])
    if upload is not None:
        st.image(upload, caption='Uploaded QR code')
        link = read_qr(upload.getvalue())
        if not link:
            st.error('No QR code could be read from that picture.')
        else:
            st.success(f'The QR code points to: {link}')
            probability, features, row, listed, reason, age_text = score(link, qr_source='qr_code')
            name, icon, advice = verdict(probability)
            if listed and name != 'Phishing':
                name, icon = 'Phishing', '🔴'
                advice = 'This domain is on a live phishing list. Do not open it.'
            st.markdown(f'### {icon} {name}')
            st.progress(probability)
            st.write(f'**Risk score: {probability:.1%}**')
            st.info(advice)
            st.caption(f'Live phishing list: {reason}  |  Domain age: {age_text}')
            with st.expander('Why this verdict?'):
                st.pyplot(shap_chart(link, features, row))

st.divider()
st.caption('FindPhish looks at the shape of a link. It never opens the page and '
           'never asks for your passwords. Treat a warning as a reason to stop, '
           'not as a certainty.')
