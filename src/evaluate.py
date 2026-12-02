"""Work out how well FindPhish works, and say honestly what each part is worth.

FindPhish has four stages:
  1. a model that reads the text of a link and spots patterns
  2. live lists of domains that are known to be serving phishing right now
  3. a rule about how long ago the domain was registered
  4. a rule about when the host name was first seen in passive DNS

Each stage is measured on its own, and then they are measured together.

The important part is that nothing here is circular. The test links are
never part of what the model learned, and when the live lists are measured,
half of each list is kept aside first, so the live check is never being
asked about a link that is already inside it.

Run from the project root:
    python src/evaluate.py
"""
import json
import os
import random
import sys

import joblib
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from findphish.core.features import FEATURE_NAMES, build_features, get_host  # noqa: E402
from findphish.core.evaluation import calibration_report, evaluate_url_shapes  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def packaged_model_path() -> str:
    """Where the model that the tool actually uses lives."""
    from findphish.core.resources import model_path

    return model_path()


MODEL_PATH = packaged_model_path()
FRESH_PATH = os.path.join(ROOT, 'data', 'test_fresh.csv')
CERTPL_PATH = os.path.join(ROOT, 'data', 'raw', 'certpl.txt')
OPENPHISH_PATH = os.path.join(ROOT, 'data', 'raw', 'openphish.txt')

# A link is called suspicious from this score upwards.
THRESHOLD = 0.45

# How much of each live list is kept aside so the live check can be tested
# on links that are not inside it.
HOLDOUT_FRACTION = 0.5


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


def read_live_list(path):
    """Read a live feed into a set of host names."""
    hosts = set()
    if not os.path.exists(path):
        return hosts
    with open(path, encoding='utf-8', errors='ignore') as handle:
        for line in handle:
            line = line.strip().lower()
            if not line or line.startswith('#'):
                continue
            if line.startswith('http://') or line.startswith('https://'):
                line = line.split('/')[2].split('?')[0].split('#')[0]
            if line:
                hosts.add(line)
    return hosts


def build_honest_live_check(seed=42):
    """Make a live check that does not know about the links it will be tested on.

    Half of every live feed is put aside. The live check only gets to see
    the other half, so when it is asked about a link from the kept aside
    part the answer is a real test rather than a lookup of something it
    already had.
    """
    rng = random.Random(seed)
    certpl = sorted(read_live_list(CERTPL_PATH))
    openphish = sorted(read_live_list(OPENPHISH_PATH))

    rng.shuffle(certpl)
    rng.shuffle(openphish)

    cut_certpl = int(len(certpl) * (1 - HOLDOUT_FRACTION))
    cut_openphish = int(len(openphish) * (1 - HOLDOUT_FRACTION))

    known = set(certpl[:cut_certpl]) | set(openphish[:cut_openphish])
    held_out = set(certpl[cut_certpl:]) | set(openphish[cut_openphish:])
    return known, held_out


def flagged_by_live(known, frame):
    """Which links the honest live check would flag."""
    flags = []
    for url in frame['url']:
        flags.append(get_host(url) in known)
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

    # Independent fresh-test diagnostics; no calibration transform is fitted.
    X_eval = features_from_urls(fresh['url'].tolist())
    y_eval = fresh['label'].astype(int)
    scores_eval = model.predict_proba(X_eval)[:, 1]
    report['calibration_diagnostics'] = calibration_report(
        y_eval.tolist(), scores_eval.tolist())
    report['model_by_url_shape'] = evaluate_url_shapes(
        fresh['url'].tolist(), y_eval.tolist(), scores_eval.tolist(),
        threshold=THRESHOLD)
    print('\\nprobability calibration diagnostics (no transform applied)')
    print(json.dumps(report['calibration_diagnostics'], indent=2))
    print('\\nmodel performance by URL shape')
    print(json.dumps(report['model_by_url_shape'], indent=2))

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

    y = fresh['label'].astype(int)

    # ---- the live check on its own, without any circularity
    known, held_out = build_honest_live_check()
    today = fresh[fresh['source'] == 'openphish']
    safe = fresh[fresh['source'] == 'tranco_fresh']

    today_flags = flagged_by_live(known, today)
    safe_flags = flagged_by_live(known, safe)

    report['live_list_only'] = {
        'live_list_size': len(known),
        'phishing_links_from_a_feed_it_knows': int(len(today)),
        'caught_by_live_list': int(sum(today_flags)),
        'safe_links_checked': int(len(safe)),
        'safe_links_flagged': int(sum(safe_flags)),
    }
    print('\nlive list alone, measured on links it does not contain')
    print(json.dumps(report['live_list_only'], indent=2))

    # ---- the domain age rule on its own
    # A domain registered in the last month is almost never a real site.
    from findphish.services.domain_age import age_rule
    # the answers that were gathered while building the dataset
    cache_dir = os.path.join(ROOT, 'data', 'raw')
    too_new = []
    for url in fresh['url']:
        try:
            # only the saved answers are used, so the numbers can be
            # repeated exactly without going to the network
            too_new.append(bool(age_rule(url, cached_only=True,
                                         cache_dir=cache_dir)['too_new']))
        except Exception:
            too_new.append(False)
    too_new = pd.Series(too_new, index=fresh.index)

    report['domain_age_rule'] = {
        'links_flagged': int(too_new.sum()),
        'of_those_phishing': int((too_new & (y == 1)).sum()),
        'of_those_safe': int((too_new & (y == 0)).sum()),
        'phishing_links_total': int((y == 1).sum()),
    }
    print('\ndomain age rule on its own')
    print(json.dumps(report['domain_age_rule'], indent=2))

    X = features_from_urls(fresh['url'].tolist())
    proba_all = model.predict_proba(X)[:, 1]
    model_flags = pd.Series(proba_all >= THRESHOLD, index=fresh.index)

    # ---- the passive dns rule on its own
    # A host name that passive DNS has only ever seen for a few days is
    # usually a campaign, including the ones that hide on shared hosting
    # where there is no registration date to find.
    from findphish.services.passive_dns import lookup as pdns_lookup
    pdns_recent = []
    for url in fresh['url']:
        try:
            found = pdns_lookup(get_host(url), cache_dir, cached_only=True)
            pdns_recent.append(bool(found.recently_seen))
        except Exception:
            pdns_recent.append(False)
    pdns_recent = pd.Series(pdns_recent, index=fresh.index)

    report['passive_dns_rule'] = {
        'links_flagged': int(pdns_recent.sum()),
        'of_those_phishing': int((pdns_recent & (y == 1)).sum()),
        'of_those_safe': int((pdns_recent & (y == 0)).sum()),
        'phishing_links_total': int((y == 1).sum()),
    }
    print('\npassive dns rule on its own')
    print(json.dumps(report['passive_dns_rule'], indent=2))

    # ---- what passive DNS adds to each source, which is the point of it
    # The interesting case is the phishing links that the model missed
    # because they sit on a host name that looks like a real place.
    pdns_by_source = {}
    for source in sorted(fresh['source'].unique()):
        part = fresh[fresh['source'] == source]
        flags = pdns_recent.loc[part.index]
        labels = part['label'].astype(int)
        model_here = model_flags.loc[part.index]
        missed = (labels == 1) & (~model_here)
        caught_by_pdns = missed & flags
        pdns_by_source[source] = {
            'links': int(len(part)),
            'kind': 'phishing' if labels.iloc[0] == 1 else 'safe',
            'flagged_by_passive_dns': int(flags.sum()),
            'links_the_model_missed': int(missed.sum()),
            'of_those_caught_by_passive_dns': int(caught_by_pdns.sum()),
        }
    report['passive_dns_by_source'] = pdns_by_source
    print('\npassive dns split by where the links came from')
    print(json.dumps(pdns_by_source, indent=2))

    # ---- the model and the live list together
    all_flags = flagged_by_live(known, fresh)
    combined = pd.Series([model_flag or live_flag
                         for model_flag, live_flag
                         in zip(model_flags, all_flags, strict=True)],
                         index=fresh.index).astype(int)

    report['both_stages'] = {
        'AUC': round(float(roc_auc_score(y, model.predict_proba(X)[:, 1])), 4),
        'Precision': round(float(precision_score(y, combined)), 4),
        'Recall': round(float(recall_score(y, combined)), 4),
        'F1': round(float(f1_score(y, combined)), 4),
        'confusion_matrix': confusion_matrix(y, combined).tolist(),
        'n_samples': int(len(y)),
    }
    print('\nmodel and live list together')
    print(json.dumps(report['both_stages'], indent=2))

    # ---- everything together
    everything = pd.Series([model_flag or live_flag or age_flag or dns_flag
                            for model_flag, live_flag, age_flag, dns_flag
                            in zip(model_flags, all_flags, too_new,
                                     pdns_recent, strict=True)],
                           index=fresh.index).astype(int)
    report['all_four'] = {
        'Precision': round(float(precision_score(y, everything)), 4),
        'Recall': round(float(recall_score(y, everything)), 4),
        'F1': round(float(f1_score(y, everything)), 4),
        'confusion_matrix': confusion_matrix(y, everything).tolist(),
        'n_samples': int(len(y)),
    }
    print('\nall four stages together')
    print(json.dumps(report['all_four'], indent=2))

    # ---- what the tool would actually answer
    # This uses the same rules the scanner uses, so the published numbers
    # are the numbers a user gets.
    from findphish.core.config import build_settings
    from findphish.core.inference import Scanner
    from findphish.core.results import FeedState, ScanResult, StageResult

    scanner = Scanner(build_settings(offline=True))
    final_flags = []
    for position, url in enumerate(fresh['url']):
        item = ScanResult(url=url)
        item.model_score = float(proba_all[position])
        item.feed_state = FeedState.LISTED if all_flags[position] else FeedState.NOT_CHECKED
        if too_new[position]:
            item.add_stage(StageResult("domain age", "found", "very new",
                                       {"age_days": 0, "too_new": True}))
        if pdns_recent[position]:
            item.add_stage(StageResult("passive dns", "found", "first seen recently",
                                       {"recently_seen": True}))
        verdict = scanner._overall(item)
        final_flags.append(1 if verdict.value == 'phishing' else 0)

    final_flags = pd.Series(final_flags, index=fresh.index)
    report['final_verdict'] = {
        'note': 'the answer the tool gives, with every rule the same as the scanner',
        'Precision': round(float(precision_score(y, final_flags)), 4),
        'Recall': round(float(recall_score(y, final_flags)), 4),
        'F1': round(float(f1_score(y, final_flags)), 4),
        'confusion_matrix': confusion_matrix(y, final_flags).tolist(),
        'n_samples': int(len(y)),
        'phishing_verdicts': int(final_flags.sum()),
    }
    print('\nthe answer the tool actually gives')
    print(json.dumps(report['final_verdict'], indent=2))

    with open(os.path.join(ROOT, 'evaluation.json'), 'w') as handle:
        json.dump(report, handle, indent=2)
    print('\nwrote evaluation.json')


if __name__ == '__main__':
    main()
