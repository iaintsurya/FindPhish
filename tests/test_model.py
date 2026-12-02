"""Tests for the trained model and the command line tool."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from findphish.core.resources import model_path  # noqa: E402

MODEL = model_path()

pytestmark = pytest.mark.skipif(
    not os.path.exists(MODEL),
    reason='the model has not been trained yet, run src/train_model.py'
)


def test_model_gives_a_number_between_0_and_1():
    import joblib
    import pandas as pd

    sys.path.insert(0, ROOT)
    from findphish.core.features import FEATURE_NAMES, build_features

    model = joblib.load(MODEL)
    features = build_features('https://example.com/login')
    row = pd.DataFrame([[features[name] for name in FEATURE_NAMES]],
                       columns=FEATURE_NAMES)
    probability = float(model.predict_proba(row)[0][1])
    assert 0.0 <= probability <= 1.0


def test_command_line_prints_a_verdict():
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, 'findphish.py'),
         'https://example.com/login'],
        capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr
    assert 'Verdict' in result.stdout


def test_command_line_json_output():
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, 'findphish.py'),
         '--json', 'https://example.com/login'],
        capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    # the old script writes one result per link, the new one wraps them
    entries = payload['results'] if isinstance(payload, dict) else payload
    assert entries[0]['verdict'] in ('phishing', 'suspicious', 'safe')


def test_live_check_finds_a_known_bad_domain(tmp_path):
    """The live list check, with a list of our own rather than a public one.

    This used to rely on a domain still being on the CERT.PL list, which
    made the test fail whenever the real list changed. Now the list is
    written into a cache folder, so the answer is always the same.
    """
    sys.path.insert(0, ROOT)
    from findphish.services import live_intelligence
    from findphish.services.live_intelligence import FEEDS, check_domain

    cache_dir = str(tmp_path / 'cache')
    os.makedirs(cache_dir, exist_ok=True)
    with open(os.path.join(cache_dir, FEEDS[0].filename), 'w', encoding='utf-8') as handle:
        handle.write('0-ilxrc-w285.p9bckp.sbs\n')
    live_intelligence._memory_cache.clear()

    try:
        result = check_domain('0-ilxrc-w285.p9bckp.sbs', cache_dir)
        assert result.listed is True

        # an ordinary site should not be flagged
        assert check_domain('github.com', cache_dir).listed is False

        # and the offline mode must never claim that a domain is clean
        offline = check_domain('github.com', cache_dir, offline=True)
        assert offline.state == 'not_checked'
        assert offline.listed is False
    finally:
        live_intelligence._memory_cache.clear()


def test_real_brand_url_scores_lower_than_a_lookalike():
    import joblib
    import pandas as pd

    sys.path.insert(0, os.path.join(ROOT, 'src'))
    from features import FEATURE_NAMES, build_features

    model = joblib.load(MODEL)

    def probability(url):
        features = build_features(url)
        row = pd.DataFrame([[features[name] for name in FEATURE_NAMES]],
                           columns=FEATURE_NAMES)
        return float(model.predict_proba(row)[0][1])

    honest = probability('https://www.paypal.com/login')
    fake = probability('http://paypal-security.com/verify/login')
    assert fake > honest
