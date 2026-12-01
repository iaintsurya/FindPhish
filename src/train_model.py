"""Train the FindPhish classifier and write out the model plus report files.

Run from the project root:
    python src/train_model.py
"""
import json
import os
import sys

import joblib
import pandas as pd
import shap
from lightgbm import LGBMClassifier
from sklearn.metrics import (confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import FEATURE_NAMES, build_features  # noqa: E402
from domain_age import was_checked  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def features_from_urls(urls):
    return pd.DataFrame([build_features(url) for url in urls])[FEATURE_NAMES]


def score(model, X, y):
    proba = model.predict_proba(X)[:, 1]
    pred = (proba >= 0.5).astype(int)
    return {
        'AUC': round(float(roc_auc_score(y, proba)), 4),
        'Precision': round(float(precision_score(y, pred)), 4),
        'Recall': round(float(recall_score(y, pred)), 4),
        'F1': round(float(f1_score(y, pred)), 4),
        'confusion_matrix': confusion_matrix(y, pred).tolist(),
        'n_samples': int(len(y)),
    }


def main():
    csv_path = os.path.join(ROOT, 'data', 'urls.csv')
    df = pd.read_csv(csv_path)
    print(f'loaded {len(df)} rows from {csv_path}')

    X = features_from_urls(df['url'].tolist())
    y = df['label'].astype(int)

    # Only keep the links whose domain age has actually been looked up.
    # Otherwise the training set would say "the age is unknown" for most
    # links, while the tool always looks it up when it scans, and the
    # model would learn the wrong lesson from that gap.
    covered = was_checked(df['url'].tolist())
    if covered.any():
        print(f'domain age was checked for {int(covered.sum())} of {len(covered)} links, '
              f'keeping only those')
        X = X[covered]
        y = y[covered]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, stratify=y, test_size=0.2, random_state=42)

    model = LGBMClassifier(
        n_estimators=400,
        learning_rate=0.05,
        num_leaves=31,
        subsample=0.9,
        colsample_bytree=0.9,
        class_weight='balanced',
        random_state=42,
        verbosity=-1,
    )
    model.fit(X_train, y_train)

    metrics = {
        'validation': score(model, X_test, y_test),
        'n_train': int(len(y_train)),
        'features': FEATURE_NAMES,
    }
    print('\nvalidation split')
    print(json.dumps(metrics['validation'], indent=2))

    # Fresh test set: phishing URLs seen live today plus legitimate domains
    # that were never part of training. This is the number worth quoting.
    fresh_path = os.path.join(ROOT, 'data', 'test_fresh.csv')
    if os.path.exists(fresh_path):
        fresh = pd.read_csv(fresh_path)
        covered = was_checked(fresh['url'].tolist())
        if covered.any():
            fresh = fresh[covered].reset_index(drop=True)
        X_fresh = features_from_urls(fresh['url'].tolist())
        y_fresh = fresh['label'].astype(int)
        metrics['fresh_test'] = score(model, X_fresh, y_fresh)
        metrics['fresh_test']['links_with_age_checked'] = int(covered.sum())
        print('\nfresh test set (never seen during training)')
        print(json.dumps(metrics['fresh_test'], indent=2))

        # The two stages of FindPhish are measured properly by evaluate.py
    else:
        print('\nno fresh test set found, run build_dataset.py first')

    joblib.dump(model, os.path.join(ROOT, 'model.pkl'))

    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X_test.iloc[:200])
    plt.figure()
    shap.summary_plot(shap_values, X_test.iloc[:200], plot_type='bar', show=False)
    plt.tight_layout()
    plt.savefig(os.path.join(ROOT, 'shap_summary.png'), dpi=140, bbox_inches='tight')
    plt.close('all')

    importance = sorted(
        zip(FEATURE_NAMES, model.feature_importances_.tolist()),
        key=lambda pair: pair[1], reverse=True)
    metrics['top_features'] = [{'feature': f, 'importance': int(v)} for f, v in importance[:10]]

    with open(os.path.join(ROOT, 'metrics.json'), 'w') as handle:
        json.dump(metrics, handle, indent=2)

    print('\nmost important features:')
    for feature, value in importance[:10]:
        print(f'  {feature:28s} {value}')

    print('\nwrote model.pkl, metrics.json, shap_summary.png')


if __name__ == '__main__':
    main()
