"""Work out how well FindPhish works, and say honestly what each part is worth.

FindPhish has two stages:
  1. a model that reads the text of a link and spots patterns
  2. a live list of domains that are known to be serving phishing right now

Each stage is measured on its own, and then they are measured together.
The live list is checked against links that are NOT in that list, otherwise
the number would be circular and would prove nothing.

Run from the project root:
    python src/evaluate.py
"""
import json
import os
import sys

import joblib
import pandas as pd
from sklearn.metrics import (confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import FEATURE_NAMES, build_features, get_host  # noqa: E402
from live_check import check_domain  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(ROOT, 'model.pkl')
FRESH_PATH = os.path.join(ROOT, 'data', 'test_fresh.csv')

# A link is called suspicious from this score upwards.
THRESHOLD = 0.45


def features_from_urls(urls):
    return pd.DataFrame([build_features(url) for url in urls])[FEATURE_NAMES]


def score_frame(model, frame):
    X = features_from_urls(frame['url'].tolist())
    y = frame['label'].astype(int)
    proba = model.predict_proba(X)[:, 1]
    pred = (proba >= THRESHOLD).astype(int)
    return {
        'AUC': round(float(roc_auc_score(y, proba)), 4),
        'Precision': round(float(precision_score(y, pred)), 4),
        'Recall': round(float(recall_score(y, pred)), 4),
        'F1': round(float(f1_score(y, pred)), 4),
        'confusion_matrix': confusion_matrix(y, pred).tolist(),
        'n_samples': int(len(y)),
    }


def live_flags(frame):
    """Which links are on the live phishing list."""
    flags = []
    for url in frame['url']:
        try:
            flags.append(bool(check_domain(get_host(url))['listed']))
        except Exception:
            flags.append(False)
    return flags


def main():
    if not os.path.exists(MODEL_PATH):
        print('No model found. Run src/train_model.py first.')
        return
    model = joblib.load(MODEL_PATH)

    if not os.path.exists(FRESH_PATH):
        print('No test set found. Run src/build_dataset.py first.')
        return
    fresh = pd.read_csv(FRESH_PATH)

    report = {'threshold': THRESHOLD}

    # ---- the model on its own, on every link it never saw during training
    report['model_only'] = score_frame(model, fresh)
    print('model alone, on links it never saw')
    print(json.dumps(report['model_only'], indent=2))

    # ---- broken down by where the links came from
    # Each source only holds one kind of link (a phishing feed or a safe
    # list), so the useful number per source is the detection rate.
    by_source = {}
    for source in sorted(fresh['source'].unique()):
        part = fresh[fresh['source'] == source]
        X_part = features_from_urls(part['url'].tolist())
        proba = model.predict_proba(X_part)[:, 1]
        flagged = proba >= THRESHOLD
        labels = part['label'].astype(int)
        by_source[source] = {
            'links': int(len(part)),
            'kind': 'phishing' if labels.iloc[0] == 1 else 'safe',
            'detection_rate': round(float(flagged.mean()), 4),
            'mean_risk_score': round(float(proba.mean()), 4),
        }
    report['model_by_source'] = by_source
    print('\nmodel alone, split by where the links came from')
    print(json.dumps(by_source, indent=2))

    # ---- the live list on its own
    # The live list is CERT.PL. OpenPhish and CERT.PL are collected by
    # different people and barely share any domain, so measuring the live
    # list against OpenPhish shows how much of a feed carries over to a
    # completely different feed.
    today = fresh[fresh['source'] == 'openphish']
    safe = fresh[fresh['source'] == 'tranco_fresh']

    today_flags = live_flags(today)
    safe_flags = live_flags(safe)
    live_on_today = sum(today_flags)
    live_on_safe = sum(safe_flags)

    report['live_list_only'] = {
        'phishing_links_from_a_different_feed': int(len(today)),
        'caught_by_live_list': int(live_on_today),
        'safe_links_checked': int(len(safe)),
        'safe_links_flagged': int(live_on_safe),
    }
    print('\nlive list alone, measured against a feed it does not contain')
    print(json.dumps(report['live_list_only'], indent=2))

    # ---- both stages together
    X = features_from_urls(fresh['url'].tolist())
    y = fresh['label'].astype(int)
    model_flags = model.predict_proba(X)[:, 1] >= THRESHOLD
    all_flags = live_flags(fresh)
    combined = [m or l for m, l in zip(model_flags, all_flags)]
    combined = pd.Series(combined, index=fresh.index).astype(int)

    report['both_stages'] = {
        'AUC': round(float(roc_auc_score(y, model.predict_proba(X)[:, 1])), 4),
        'Precision': round(float(precision_score(y, combined)), 4),
        'Recall': round(float(recall_score(y, combined)), 4),
        'F1': round(float(f1_score(y, combined)), 4),
        'confusion_matrix': confusion_matrix(y, combined).tolist(),
        'n_samples': int(len(y)),
    }
    print('\nboth stages together')
    print(json.dumps(report['both_stages'], indent=2))

    with open(os.path.join(ROOT, 'evaluation.json'), 'w') as handle:
        json.dump(report, handle, indent=2)
    print('\nwrote evaluation.json')


if __name__ == '__main__':
    main()
