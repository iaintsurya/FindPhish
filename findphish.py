"""FindPhish - check a link before you click it.

Command line use:
    python findphish.py https://example.com/login
    python findphish.py --qr photo.png
    python findphish.py --file links.txt
    python findphish.py --url https://a.example --explain
"""
import argparse
import json
import os
import sys

import joblib
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'src'))
from features import FEATURE_NAMES, build_features  # noqa: E402
from live_check import check_url  # noqa: E402

ROOT = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(ROOT, 'model.pkl')

MODEL = None


def get_model():
    global MODEL
    if MODEL is None:
        if not os.path.exists(MODEL_PATH):
            print('No model found. Train it first:\n'
                  '    python src/build_dataset.py\n'
                  '    python src/train_model.py', file=sys.stderr)
            sys.exit(1)
        MODEL = joblib.load(MODEL_PATH)
    return MODEL


def verdict_for(probability):
    if probability >= 0.75:
        return 'PHISHING', 'very likely a phishing link, do not open it'
    if probability >= 0.45:
        return 'SUSPICIOUS', 'something about this link looks off, be careful'
    return 'SAFE', 'no phishing signs found in the link'


def score_url(url, qr_source='none', live=True, check_age=True):
    """Score a link with the model, then check it against the live list.

    The two checks work together. The model reads the shape of the link and
    catches new tricks it has never seen. The live list catches domains that
    are already known to be serving phishing, even when the link looks
    harmless on the surface.
    """
    model = get_model()

    # If the domain age has never been looked up, look it up now. A link
    # that was registered last week is worth knowing about, and this is the
    # only call that waits for the network.
    if check_age:
        try:
            from domain_age import get_age
            from features import get_host, registrable_domain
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

    listed = False
    live_reason = 'live list was not checked'
    if live:
        try:
            result = check_url(url)
            listed = bool(result.get('listed'))
            live_reason = result.get('reason', live_reason)
        except Exception:
            live_reason = 'live list could not be reached'

    if listed:
        probability = max(probability, 0.99)

    # A domain that was registered days ago is almost never a real site.
    # This is a rule rather than something the model learned, because a
    # blocklist is full of domains that no longer exist, and letting the
    # model learn "the age is unknown means phishing" would be an artefact
    # of the data rather than a real pattern.
    age = {'looked_up': False, 'age': None, 'too_new': False, 'reason': ''}
    if check_age:
        try:
            from domain_age import age_rule
            age = age_rule(url)
        except Exception:
            age = {'looked_up': False, 'age': None, 'too_new': False,
                   'reason': 'the age of this domain is not known'}
    if age.get('too_new'):
        probability = max(probability, 0.9)

    label, advice = verdict_for(probability)
    if listed and label != 'PHISHING':
        label = 'PHISHING'
        advice = 'this domain is on a live phishing list, do not open it'
    elif age.get('too_new') and label != 'PHISHING':
        label = 'PHISHING'
        advice = 'this domain was only registered days ago, do not open it'

    age_text = age.get('reason') or 'the age of this domain is not known'
    return {'url': url, 'probability': probability, 'verdict': label,
            'advice': advice, 'features': features,
            'live_listed': listed, 'live_reason': live_reason,
            'domain_age': age_text, 'domain_too_new': bool(age.get('too_new'))}


def explain_url(url, qr_source='none'):
    """Return the reasons behind a verdict, using SHAP values."""
    try:
        import shap
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError:
        return None

    model = get_model()
    features = build_features(url, qr_source)
    row = pd.DataFrame([[features[name] for name in FEATURE_NAMES]],
                       columns=FEATURE_NAMES)
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(row)
    if isinstance(shap_values, list):
        shap_values = shap_values[0]
    base = explainer.expected_value
    if isinstance(base, list):
        base = base[0]

    contributions = sorted(zip(FEATURE_NAMES, shap_values[0]),
                           key=lambda pair: abs(pair[1]), reverse=True)

    plt.figure()
    shap.waterfall_plot(shap.Explanation(values=shap_values[0],
                                         base_values=base,
                                         data=row.iloc[0].values,
                                         feature_names=FEATURE_NAMES),
                        show=False)
    plt.tight_layout()
    out_path = os.path.join(ROOT, 'last_scan_explanation.png')
    plt.savefig(out_path, dpi=140, bbox_inches='tight')
    plt.close('all')
    return out_path, contributions, features


def read_qr_image(path):
    """Pull a URL out of a QR code image."""
    try:
        import cv2
    except ImportError:
        print('Reading QR codes needs opencv:\n'
              '    pip install opencv-python-headless', file=sys.stderr)
        sys.exit(1)

    detector = cv2.QRCodeDetector()
    image = cv2.imread(path)
    if image is None:
        print(f'Could not open the image {path}', file=sys.stderr)
        sys.exit(1)
    data, points, _ = detector.detectAndDecode(image)
    if not data:
        print('No QR code found in that image', file=sys.stderr)
        sys.exit(1)
    return data


def print_result(result, explain=False):
    bar_len = 30
    filled = int(round(result['probability'] * bar_len))
    bar = '#' * filled + '.' * (bar_len - filled)
    print()
    print(f'  URL        {result["url"]}')
    print(f'  Risk       [{bar}] {result["probability"]:.1%}')
    print(f'  Verdict    {result["verdict"]} - {result["advice"]}')
    print(f'  Live list  {result["live_reason"]}')
    print(f'  Domain age {result["domain_age"]}')
    if explain:
        path, contributions, values = explain_url(result['url'])
        print('\n  Why this verdict:')
        for name, value in contributions[:5]:
            direction = 'towards phishing' if value > 0 else 'towards safe'
            print(f'    {name:26s} = {values[name]:<10} {value:+.3f}  ({direction})')
        if path:
            print(f'\n  Chart saved to {path}')


def main():
    parser = argparse.ArgumentParser(
        description='Check whether a link is a phishing page before you open it.')
    parser.add_argument('url', nargs='?', help='the link to check')
    parser.add_argument('--url', dest='url_flag', help='the link to check')
    parser.add_argument('--qr', help='path to a picture of a QR code')
    parser.add_argument('--file', help='text file with one link per line')
    parser.add_argument('--explain', action='store_true',
                        help='show the reasons behind the verdict')
    parser.add_argument('--json', action='store_true', help='print results as JSON')
    parser.add_argument('--no-live', action='store_true',
                        help='skip the live phishing list check')
    args = parser.parse_args()

    url = args.url or args.url_flag
    results = []

    if args.qr:
        url = read_qr_image(args.qr)
        print(f'QR code contains: {url}')
        results.append(score_url(url, qr_source='qr_code', live=not args.no_live))
    elif args.file:
        with open(args.file, encoding='utf-8') as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith('#'):
                    results.append(score_url(line, live=not args.no_live))
    elif url:
        results.append(score_url(url, live=not args.no_live))
    else:
        parser.print_help()
        return

    if args.json:
        print(json.dumps(results, indent=2))
        return

    for result in results:
        print_result(result, explain=args.explain)


if __name__ == '__main__':
    main()
