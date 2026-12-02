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
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from findphish.core.features import FEATURE_NAMES, build_features  # noqa: E402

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
        # Random internal validation: a held-out 20% of the training data,
        # drawn with train_test_split. Useful during development but NOT the
        # number worth quoting, because the test rows can still share hosts
        # with training rows.
        'validation': {
            'split': 'random_internal_validation',
            'method': 'train_test_split stratify=label test_size=0.2 random_state=42',
            **score(model, X_test, y_test),
        },
        'n_train': int(len(y_train)),
        'n_validation': int(len(y_test)),
        'features': FEATURE_NAMES,
    }
    print('\nvalidation split (random internal hold-out)')
    print(json.dumps(metrics['validation'], indent=2))

    # Fresh test set: phishing URLs seen live today plus legitimate domains
    # that were never part of training. This is the number worth quoting.
    fresh_path = os.path.join(ROOT, 'data', 'test_fresh.csv')
    if os.path.exists(fresh_path):
        fresh = pd.read_csv(fresh_path)
        X_fresh = features_from_urls(fresh['url'].tolist())
        y_fresh = fresh['label'].astype(int)
        metrics['fresh_test'] = {
            'split': 'independent_held_out_test',
            'method': 'hosts and owned domains used in training are excluded',
            **score(model, X_fresh, y_fresh),
        }
        print('\nfresh test set (independent held-out evaluation)')
        print(json.dumps(metrics['fresh_test'], indent=2))

        # The two stages of FindPhish are measured properly by evaluate.py
    else:
        print('\nno fresh test set found, run build_dataset.py first')

    # The model lives inside the package, because that is where the tool
    # looks for it. There is only one copy, so a freshly trained model is
    # always the one that gets used.
    from findphish.core.resources import feature_fingerprint, model_path, write_manifest

    target = model_path()
    os.makedirs(os.path.dirname(target), exist_ok=True)
    joblib.dump(model, target)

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
        zip(FEATURE_NAMES, model.feature_importances_.tolist(), strict=True),
        key=lambda pair: pair[1], reverse=True)
    metrics['top_features'] = [{'feature': f, 'importance': int(v)} for f, v in importance[:10]]

    with open(os.path.join(ROOT, 'metrics.json'), 'w') as handle:
        json.dump(metrics, handle, indent=2)

    print('\nmost important features:')
    for feature, value in importance[:10]:
        print(f'  {feature:28s} {value}')

    # The manifest is written straight after the model, so the checksum in
    # it can never be out of date.
    import lightgbm

    schema = {
        'model_version': '1.1.0',
        'feature_schema_version': '1',
        'feature_count': len(FEATURE_NAMES),
        'feature_names': list(FEATURE_NAMES),
        'feature_fingerprint': feature_fingerprint(FEATURE_NAMES),
        'framework': 'lightgbm',
        'framework_version': lightgbm.__version__,
        'training_dataset': 'data/urls.csv',
        'evaluation_report': 'evaluation.json',
        'thresholds': {'suspicious': 0.45, 'phishing': 0.80},
    }
    entries = write_manifest(schema=schema)
    print(f'\nmanifest written for {target}')
    print(f'  sha256 {entries["model.pkl"]["sha256"]}')

    print('\nwrote the model, metrics.json, shap_summary.png')


if __name__ == '__main__':
    main()
