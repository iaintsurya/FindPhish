
import json, os, subprocess, sys
import pandas as pd
sys.path.insert(0, "src")
from features import FEATURE_NAMES, build_features
from domain_age import age_rule
import joblib

print("=== what the repo actually contains ===")
for path in ["findphish.py", "app/app.py", "src/features.py", "src/build_dataset.py",
             "src/train_model.py", "src/evaluate.py", "src/live_check.py",
             "src/domain_age.py", "src/fetch_domain_ages.py",
             "tests/test_features.py", "tests/test_model.py",
             "README.md", "ethics.txt", "model.pkl", "evaluation.json",
             "metrics.json", "shap_summary.png", "data/wordlist.txt"]:
    print(f"  {'yes' if os.path.exists(path) else 'NO ':4s} {path}")

print()
print("=== the model matches the features ===")
model = joblib.load("model.pkl")
print("  model expects", model.n_features_in_, "features")
print("  code produces", len(FEATURE_NAMES), "features")

print()
print("=== the three stages on a real link ===")
from findphish import score_url
for url in ["http://paypal-security.com/verify/login",
            "https://github.com/torvalds/linux",
            "https://www.microsoftonline.com/signin"]:
    r = score_url(url)
    print(f"  {r['probability']:6.1%} {r['verdict']:10s} live={r['live_listed']!s:5s} "
          f"new={r['domain_too_new']!s:5s} {url}")

print()
print("=== the results file ===")
ev = json.load(open("evaluation.json"))
print("  model only     ", ev["model_only"]["Precision"], ev["model_only"]["Recall"])
print("  plus live list ", ev["both_stages"]["Precision"], ev["both_stages"]["Recall"])
print("  plus age rule  ", ev["all_three"]["Precision"], ev["all_three"]["Recall"])
print("  age rule alone ", ev["domain_age_rule"])
