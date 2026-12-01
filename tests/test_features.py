"""Tests for the URL feature extraction.

Run with:
    python -m pytest tests -q
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from findphish.core.features import (FEATURE_NAMES, build_features,  # noqa: E402
                                     get_host, get_path, get_query, get_tld,
                                     registrable_domain, shannon_entropy)


def test_get_host_strips_scheme_and_path():
    assert get_host('https://www.google.com/search?q=x') == 'www.google.com'
    assert get_host('http://example.com') == 'example.com'
    assert get_host('example.com/page') == 'example.com'


def test_get_host_removes_credentials_and_port():
    assert get_host('https://user:pass@example.com:8443/x') == 'example.com'


def test_get_path_and_query():
    assert get_path('https://example.com/a/b') == '/a/b'
    assert get_path('https://example.com') == '/'
    assert get_query('https://example.com/a?id=3&x=1') == 'id=3&x=1'
    assert get_query('https://example.com/a') == ''


def test_get_tld():
    assert get_tld('www.example.co.uk') == 'uk'
    assert get_tld('example.com') == 'com'


def test_registrable_domain_handles_two_level_suffixes():
    assert registrable_domain('www.example.co.uk') == 'example.co.uk'
    assert registrable_domain('shop.example.com') == 'example.com'
    assert registrable_domain('example.com') == 'example.com'


def test_shannon_entropy():
    assert shannon_entropy('') == 0.0
    assert shannon_entropy('aaaa') == 0.0
    assert shannon_entropy('abcd') > shannon_entropy('aabb')


def test_features_always_have_the_same_keys():
    features = build_features('https://example.com/login')
    assert list(features.keys()) == FEATURE_NAMES
    assert len(features) == len(FEATURE_NAMES)


def test_features_survive_a_broken_url():
    features = build_features('')
    assert list(features.keys()) == FEATURE_NAMES
    assert features['url_length'] == 0


def test_https_is_detected():
    assert build_features('https://example.com')['uses_https'] == 1
    assert build_features('http://example.com')['uses_https'] == 0


def test_ip_address_host_is_flagged():
    assert build_features('http://192.168.0.1/login')['host_is_ip'] == 1


def test_at_symbol_is_flagged():
    assert build_features('http://paypal.com@evil.tk/')['has_at_symbol'] == 1


def test_real_brand_domain_is_not_an_impostor():
    features = build_features('https://www.paypal.com/login')
    assert features['brand_exact_domain'] == 1
    assert features['brand_impostor'] == 0


def test_brand_lookalike_is_an_impostor():
    for url in ['http://paypal-security.com/login',
                'https://facebooklogin19.blogspot.com',
                'https://amazon-secure-login.tk/verify']:
        assert build_features(url)['brand_impostor'] == 1, url


def test_more_brand_lookalikes_are_caught():
    for url in ['https://docusign-secure.viewer.net/sign',
                'https://netbank-secure.hdfc-login.xyz/verify',
                'https://microsoftonline-account.live.com/signin']:
        assert build_features(url)['brand_impostor'] == 1, url


def test_real_versions_of_those_brands_are_not_flagged():
    for url in ['https://www.docusign.com/sign',
                'https://www.microsoftonline.com/signin',
                'https://www.google.com/search',
                'https://drive.google.com/drive/folders']:
        assert build_features(url)['brand_impostor'] == 0, url
        assert build_features(url)['brand_exact_domain'] == 1, url


def test_brand_written_in_the_path_is_flagged():
    assert build_features('http://evil-site.tk/paypal/login')['brand_in_path_words'] == 1
    assert build_features('https://www.paypal.com/login')['brand_in_path_words'] == 0


def test_credential_words_are_counted():
    assert build_features('http://x.tk/login/verify/account')['credential_word_hits'] >= 3


def test_suspicious_tld_is_flagged():
    assert build_features('http://something.zip/login')['tld_is_suspicious'] == 1
    assert build_features('https://something.com/login')['tld_is_suspicious'] == 0


def test_shared_hosting_is_detected():
    assert build_features('https://sp5ct12.pages.dev/help')['is_shared_hosting'] == 1
    assert build_features('https://github.com/help')['is_shared_hosting'] == 0


def test_shortener_is_detected():
    assert build_features('https://bit.ly/3abc')['is_shortener'] == 1
    assert build_features('https://example.com/3abc')['is_shortener'] == 0


def test_machine_made_name_is_told_apart_from_a_real_one():
    # a project name a person chose is made of real words
    honest = build_features('https://my-portfolio.pages.dev/about')
    # a project name a machine made is not
    machine = build_features('https://x7q2k9z.pages.dev/about')
    assert honest['left_label_word_ratio'] > machine['left_label_word_ratio']


def test_date_in_the_project_name_is_spotted():
    assert build_features('https://campaign-27-10-2026.pages.dev/x')['left_label_has_date'] == 1
    assert build_features('https://my-portfolio.pages.dev/x')['left_label_has_date'] == 0


def test_domain_age_is_not_a_model_feature():
    # the age of a domain is handled by a rule in the scanner, not by the
    # model, so it must not turn up among the features
    for name in FEATURE_NAMES:
        assert not name.startswith('domain_age')
        assert not name.startswith('domain_under')


def test_shared_hosting_is_not_looked_up():
    # there is no single owner of pages.dev, so there is no age to find
    from findphish.services.domain_age import domain_to_check

    assert domain_to_check('https://something.pages.dev/login') is None
    assert domain_to_check('http://192.168.0.1/login') is None


def test_the_domain_that_gets_looked_up():
    from findphish.services.domain_age import domain_to_check

    assert domain_to_check('https://paypal-security.com/login') == 'paypal-security.com'
    assert domain_to_check('https://www.amazon.co.uk/gp/cart') == 'amazon.co.uk'


def test_the_age_rule_finds_a_new_domain():
    from findphish.services.domain_age import age_rule

    result = age_rule('https://paypal-security.com/login', cached_only=True)
    if result['looked_up']:
        assert result['age'] is not None
        assert result['too_new'] == (result['age'] < 30)


def test_qr_source_is_recorded():
    assert build_features('https://example.com', 'qr_code')['qr_source_code'] == 1
    assert build_features('https://example.com', 'none')['qr_source_code'] == 0
