"""The old import path for the feature code.

The real implementation lives in the findphish package now. The trainer,
the evaluation and the scanner all import it from there, so the features
they use can never drift apart.

This file is kept so that anything still doing "from features import ..."
keeps working.
"""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from findphish.core.features import (  # noqa: F401,E402
    BRAND_DOMAINS,
    CREDENTIAL_WORDS,
    FEATURE_NAMES,
    POPULAR_BRANDS,
    SHARED_HOSTING,
    SHORTENER_DOMAINS,
    SUSPICIOUS_EXTENSIONS,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    build_features,
    english_words,
    get_host,
    get_path,
    get_query,
    get_tld,
    registrable_domain,
    shannon_entropy,
    word_ratio,
)

__all__ = [
    "BRAND_DOMAINS", "CREDENTIAL_WORDS", "FEATURE_NAMES", "POPULAR_BRANDS",
    "SHARED_HOSTING", "SHORTENER_DOMAINS", "SUSPICIOUS_EXTENSIONS",
    "SUSPICIOUS_KEYWORDS", "SUSPICIOUS_TLDS", "build_features",
    "english_words", "get_host", "get_path", "get_query", "get_tld",
    "registrable_domain", "shannon_entropy", "word_ratio",
]
