
import json, os, sys
import joblib
import pandas as pd
sys.path.insert(0, "src")
from features import FEATURE_NAMES, build_features
from domain_age import was_checked
from sklearn.model_selection import train_test_split
from lightgbm import LGBMClassifier
from sklearn.metrics import roc_auc_score, precision_score, recall_score, f1_score

ROOT = "."
df = pd.read_csv("data/urls.csv")
fresh = pd.read_csv("data/test_fresh.csv")

def feats(urls):
    return pd.DataFrame([build_features(u) for u in urls])[FEATURE_NAMES]

def report(name, model, frame, names=None):
    X = feats(frame["url"].tolist())
    if names is not None:
        X = X[names]
    y = frame["label"].astype(int)
    p = model.predict_proba(X)[:, 1]
    pred = (p >= 0.45).astype(int)
    print(f"{name:26s} AUC {roc_auc_score(y,p):.4f} P {precision_score(y,pred):.4f} "
          f"R {recall_score(y,pred):.4f} F1 {f1_score(y,pred):.4f}  n={len(y)}")

checked = was_checked(fresh["url"].tolist())
fresh_checked = fresh[checked].reset_index(drop=True)
print(f"test links with age checked: {len(fresh_checked)} of {len(fresh)}")

# ---- baseline: the features that do not need a network
base_names = [n for n in FEATURE_NAMES if not n.startswith("domain_")]

def train(names, frame):
    X = feats(frame["url"].tolist())[names]
    y = frame["label"].astype(int)
    Xtr, Xte, ytr, yte = train_test_split(X, y, stratify=y, test_size=0.2, random_state=42)
    m = LGBMClassifier(n_estimators=400, learning_rate=0.05, num_leaves=31,
                        subsample=0.9, colsample_bytree=0.9, class_weight="balanced",
                        random_state=42, verbosity=-1)
    m.fit(Xtr, ytr)
    return m

train_checked = df[was_checked(df["url"].tolist())].reset_index(drop=True)
print(f"training links with age checked: {len(train_checked)} of {len(df)}")

if len(train_checked) > 100 and len(fresh_checked) > 50:
    m_base = train(base_names, train_checked)
    m_age = train(FEATURE_NAMES, train_checked)
    print()
    report("without age (same rows)", m_base, fresh_checked, base_names)
    report("with age (same rows)", m_age, fresh_checked, FEATURE_NAMES)
    print()
    for source in sorted(fresh_checked["source"].unique()):
        part = fresh_checked[fresh_checked["source"] == source]
        report(f"  {source} (no age)", m_base, part, base_names)
        report(f"  {source} (with age)", m_age, part, FEATURE_NAMES)
else:
    print("not enough covered rows yet to compare")
