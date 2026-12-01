"""Feature extraction for FindPhish.

Everything here is computed offline from the URL string itself, so scanning a
URL never needs a network round trip (except for optional short-link expansion).

The same module is used by the trainer, the command line tool and the web app,
so the features can never drift apart between training and prediction.
"""
import math
import os
import re
from collections import Counter

# Domains that hide the real destination behind a redirect.
SHORTENER_DOMAINS = (
    'bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'goo.gl',
    'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 't.ly', 'lnkd.in',
)

# Top level domains that show up far more often in attacks than in real use.
SUSPICIOUS_TLDS = (
    'zip', 'mov', 'xyz', 'top', 'click', 'link', 'gq', 'cf', 'tk', 'ml',
    'work', 'rest', 'country', 'kim', 'men', 'buzz',
)

# Words that appear in the landing pages of credential harvesting pages.
SUSPICIOUS_KEYWORDS = (
    'login', 'log-in', 'signin', 'sign-in', 'verify', 'verification',
    'account', 'update', 'confirm', 'secure', 'security', 'unlock',
    'suspended', 'billing', 'payment', 'wallet', 'seed', 'recover',
    'reactivate', 'webscr', 'auth', 'session', 'password', 'otp', '2fa',
)

# Brands that get impersonated; the real brand must appear in the registrable
# domain, not just in a subdomain or the path.
# The real domains of the brands that get impersonated. A link to
# microsoftonline.com is fine, a link to microsoftonline-secure.xyz is not.
# Matching against this list is much safer than looking for the brand name
# inside the domain, because microsoftonline.com starts with "microsoft".
BRAND_DOMAINS = {
    'google': {'google.com', 'google.co.in', 'google.co.uk', 'youtube.com',
               'gmail.com', 'drive.google.com', 'googleusercontent.com'},
    'microsoft': {'microsoft.com', 'microsoftonline.com', 'live.com',
                  'office.com', 'office365.com', 'outlook.com', 'hotmail.com',
                  'sharepoint.com', 'azure.com'},
    'apple': {'apple.com', 'icloud.com', 'itunes.com'},
    'amazon': {'amazon.com', 'amazon.in', 'amazon.co.uk', 'aws.amazon.com',
               'amazonpay.com'},
    'facebook': {'facebook.com', 'fb.com', 'messenger.com', 'meta.com'},
    'instagram': {'instagram.com', 'cdninstagram.com'},
    'whatsapp': {'whatsapp.com', 'wa.me'},
    'paypal': {'paypal.com', 'paypal.me', 'paypalobjects.com'},
    'netflix': {'netflix.com', 'nflxext.com'},
    'linkedin': {'linkedin.com', 'licdn.com'},
    'telegram': {'telegram.org', 'telegram.me', 't.me'},
    'twitter': {'twitter.com', 'x.com', 't.co'},
    'youtube': {'youtube.com', 'youtu.be'},
    'spotify': {'spotify.com', 'scdn.co'},
    'binance': {'binance.com', 'binance.us'},
    'coinbase': {'coinbase.com', 'wallet.coinbase.com'},
    'metamask': {'metamask.io', 'metamask.com'},
    'chase': {'chase.com', 'jpmorganchase.com'},
    'wellsfargo': {'wellsfargo.com'},
    'hsbc': {'hsbc.com', 'hsbc.co.uk'},
    'sbi': {'sbi.co.in', 'onlinesbi.sbi'},
    'flipkart': {'flipkart.com'},
    'zomato': {'zomato.com'},
    'docusign': {'docusign.com', 'docusign.net'},
    'dropbox': {'dropbox.com', 'dropboxusercontent.com'},
    'icloud': {'icloud.com', 'apple.com'},
    'drive': {'drive.google.com', 'google.com'},
    'outlook': {'outlook.com', 'microsoft.com', 'microsoftonline.com'},
    'office365': {'office.com', 'office365.com', 'microsoft.com'},
    'microsoftonline': {'microsoftonline.com', 'microsoft.com'},
    'yahoo': {'yahoo.com', 'yahoo.co.in'},
    'protonmail': {'protonmail.com', 'proton.me'},
    'mega': {'mega.nz', 'mega.io'},
    'wechat': {'wechat.com', 'weixin.qq.com'},
    'alipay': {'alipay.com'},
    'ebay': {'ebay.com', 'ebay.co.uk'},
    'walmart': {'walmart.com'},
    'target': {'target.com'},
    'bestbuy': {'bestbuy.com'},
    'costco': {'costco.com'},
    'steam': {'steampowered.com', 'steamcommunity.com'},
    'epic': {'epicgames.com'},
    'roblox': {'roblox.com'},
    'discord': {'discord.com', 'discord.gg'},
    'reddit': {'reddit.com'},
    'snapchat': {'snapchat.com'},
    'pinterest': {'pinterest.com'},
    'tiktok': {'tiktok.com'},
    'adobe': {'adobe.com', 'acrobat.adobe.com'},
    'dhl': {'dhl.com'},
    'fedex': {'fedex.com'},
    'ups': {'ups.com'},
    'usps': {'usps.com', 'usps.gov'},
    'royalmail': {'royalmail.com'},
    'netbank': {'netbank.com'},
    'hdfc': {'hdfcbank.com', 'hdfc.net'},
    'icici': {'icicibank.com'},
    'axisbank': {'axisbank.com'},
    'kotak': {'kotak.com', 'kotak.in'},
    'indusind': {'indusind.com'},
    'pnb': {'pnbindia.in', 'pnb.co.in'},
    'airtel': {'airtel.in', 'airtel.com'},
    'jio': {'jio.com', 'myjio.com'},
    'vodafone': {'vodafone.in', 'vodafone.com'},
    'railway': {'irctc.co.in', 'indianrail.gov.in'},
    'irctc': {'irctc.co.in'},
    'nta': {'nta.gov.in'},
    'income': {'incometax.gov.in', 'incometax.nic.in'},
    'wallet': {'metamask.io', 'trustwallet.com'},
    'ledger': {'ledger.com'},
    'trezor': {'trezor.io'},
    'crypto': {'coinbase.com', 'binance.com'},
}

# Brand names that are looked for inside a link.
POPULAR_BRANDS = (
    'google', 'facebook', 'instagram', 'whatsapp', 'amazon', 'paypal',
    'netflix', 'microsoft', 'apple', 'linkedin', 'telegram', 'twitter',
    'youtube', 'spotify', 'binance', 'coinbase', 'metamask', 'chase',
    'wellsfargo', 'hsbc', 'sbi', 'flipkart', 'amazon.in', 'zomato',
    # the names that show up most often in fake sign in pages
    'docusign', 'dropbox', 'icloud', 'drive', 'outlook', 'office365',
    'microsoftonline', 'googleusercontent', 'yahoo', 'protonmail', 'mega',
    'wechat', 'alipay', 'ebay', 'walmart', 'target', 'bestbuy', 'costco',
    'steam', 'epic', 'roblox', 'discord', 'reddit', 'snapchat', 'pinterest',
    'tiktok', 'adobe', 'dhl', 'fedex', 'ups', 'usps', 'royalmail',
    'netbank', 'hdfc', 'icici', 'axisbank', 'kotak', 'indusind', 'pnb',
    'airtel', 'jio', 'vodafone', 'railway', 'irctc', 'nta', 'income',
    'wallet', 'ledger', 'trezor', 'crypto', 'coinbase', 'binance',
)

# Hosting platforms where both honest sites and phishing pages live. The
# model needs to know that a pages.dev or vercel.app address is not proof of
# anything on its own.
SHARED_HOSTING = (
    'vercel.app', 'pages.dev', 'blogspot.com', 'netlify.app', 'workers.dev',
    'web.app', 'firebaseapp.com', 'weebly.com', 'github.io', 'herokuapp.com',
    'wixsite.com', 'square.site', 'glitch.me', 'azurewebsites.net',
    '000webhostapp.com', 's3.amazonaws.com', 'cloudfront.net', 'app.dev',
)

# Words that make a URL readable as phishing without any lookups.
CREDENTIAL_WORDS = ('login', 'signin', 'verify', 'account', 'password', 'secure', 'auth')

QR_SOURCES = ['none', 'qr_code', 'printed', 'social_media', 'email', 'sms']

FEATURE_NAMES = [
    'url_length',
    'host_length',
    'path_length',
    'query_length',
    'num_subdomains',
    'num_dots',
    'tld_length',
    'tld_is_suspicious',
    'uses_https',
    'host_is_ip',
    'has_at_symbol',
    'has_punycode',
    'has_port',
    'has_double_slash',
    'digit_ratio_in_host',
    'hyphen_count_in_host',
    'underscore_in_host',
    'keyword_hits',
    'credential_word_hits',
    'brand_exact_domain',
    'brand_impostor',
    'brand_in_path_words',
    'is_shortener',
    'path_depth',
    'query_param_count',
    'has_suspicious_file_ext',
    'host_entropy',
    'all_digits_host',
    'starts_with_www',
    'is_shared_hosting',
    'shared_hosting_subdomain_count',
    'subdomain_entropy',
    'left_label_word_ratio',
    'left_label_digit_ratio',
    'left_label_has_date',
    'left_label_segment_count',
    'domain_age_known',
    'domain_age_log',
    'domain_under_30_days',
    'domain_under_180_days',
    'domain_under_365_days',
    'qr_source_code',
    'qr_source_printed',
    'qr_source_social',
    'qr_source_email',
    'qr_source_sms',
]

SUSPICIOUS_EXTENSIONS = ('.exe', '.apk', '.scr', '.zip', '.msi', '.bat', '.ps1', '.dmg', '.jar')


def _safe_div(a, b):
    return a / b if b else 0.0


# A list of ordinary English words. It is used to tell a name that a person
# chose ("my-portfolio") from one that a machine made ("x7q2k9z"), which is
# a strong hint on its own.
#
# The list that ships with the project is used first, so the feature works
# the same way on every machine. The system dictionary is only a backup.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_WORD_LIST_PATHS = (
    os.path.join(_ROOT, 'data', 'wordlist.txt'),
    '/usr/share/dict/words',
    '/usr/share/dict/american-english',
    '/usr/share/dict/british-english',
)
_words = None


def english_words():
    """Load an English word list once."""
    global _words
    if _words is not None:
        return _words
    words = set()
    for path in _WORD_LIST_PATHS:
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding='utf-8', errors='ignore') as handle:
                for line in handle:
                    word = line.strip().lower()
                    if word and word.isalpha():
                        words.add(word)
        except OSError:
            continue
        if words:
            break
    _words = words
    return words


def word_ratio(label):
    """How much of a label is made of real words, between 0 and 1.

    "my-portfolio" gives 1.0 because both parts are words, while
    "x7q2k9z" gives 0.0 because nothing in it is a word.
    """
    # Split on anything that is not a letter or a number, so "my-portfolio"
    # becomes two words while "x7q2k9z" stays one meaningless piece.
    parts = [p for p in re.split(r'[^a-z0-9]+', (label or '').lower()) if p]
    if not parts:
        return 0.0
    words = english_words()
    if not words:
        return 0.5  # no word list available, so do not judge
    known = sum(1 for part in parts if part in words)
    return known / len(parts)


def get_host(url):
    """Return the host part of a URL (without scheme, port or path)."""
    if not url:
        return ''
    without_scheme = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.\-]*://', '', url)
    host = without_scheme.split('/')[0].split('?')[0].split('#')[0]
    host = host.split('@')[-1]          # drop credentials
    host = host.split(':')[0]            # drop port
    return host.lower()


def get_path(url):
    without_scheme = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.\-]*://', '', url)
    rest = without_scheme.split('/', 1)
    return '/' + rest[1] if len(rest) > 1 else '/'


def get_query(url):
    return url.split('?', 1)[1].split('#')[0] if '?' in url else ''


def get_tld(host):
    parts = host.split('.')
    return parts[-1] if len(parts) > 1 else ''


def registrable_domain(host):
    """Approximate the registrable domain (handles two level suffixes like co.uk)."""
    parts = host.split('.')
    if len(parts) <= 2:
        return host
    two_level = ('co.uk', 'org.uk', 'ac.uk', 'gov.in', 'co.in', 'com.au',
                 'com.br', 'co.jp', 'co.nz', 'com.sg', 'co.za')
    if '.'.join(parts[-2:]) in two_level and len(parts) >= 3:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def expand_short_url(url, timeout=3):
    """Follow a redirect if the URL points at a known shortener.

    Uses a plain HTTP request with redirects enabled. Any failure (offline,
    timeout, blocked) returns the original URL, so scanning never breaks.
    """
    import requests

    host = get_host(url)
    if not any(host == s or host.endswith('.' + s) for s in SHORTENER_DOMAINS):
        return url
    try:
        response = requests.get(url, allow_redirects=True, timeout=timeout,
                                headers={'User-Agent': 'Mozilla/5.0'})
        return response.url
    except Exception:
        return url


def domain_age_days(host):
    """How many days ago the domain was registered, or None if unknown.

    The answer comes from a saved lookup file, so training and scanning do
    not have to wait for the network. Shared hosting platforms have no
    single owner and are skipped.
    """
    if not host:
        return None
    if any(host == p or host.endswith('.' + p) for p in SHARED_HOSTING):
        return None
    domain = registrable_domain(host)
    if not domain:
        return None

    try:
        from domain_age import get_cached_age
    except ImportError:
        return None
    return get_cached_age(domain)


def build_features(url, qr_source='none'):
    """Turn a URL into an ordered dictionary of numeric features.

    Most features are read from the real destination, so a shortened link is
    judged by the page it actually leads to. The shortener flag is read from
    the original link instead, because that stays true whether or not the
    redirect could be followed.
    """
    url = (url or '').strip()
    original_host = get_host(url)
    was_shortened = 1 if any(original_host == s or original_host.endswith('.' + s)
                             for s in SHORTENER_DOMAINS) else 0
    expanded = expand_short_url(url)
    host = get_host(expanded)
    path = get_path(expanded)
    query = get_query(expanded)

    labels = host.split('.') if host else []
    tld = get_tld(host)
    reg_domain = registrable_domain(host)
    lowered = expanded.lower()

    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lowered)
    credential_hits = sum(1 for kw in CREDENTIAL_WORDS if kw in lowered)

    # Brand handling. A phishing page usually wears a famous name without
    # being that company: paypal-security.com, facebooklogin19.blogspot.com.
    # The only trustworthy case is when the registrable domain is exactly
    # the brand domain itself, so the three cases are kept apart.
    brand_exact = 0
    brand_impostor = 0

    # Brand handling. A phishing page usually wears a famous name without
    # being that company: paypal-security.com, facebooklogin19.blogspot.com.
    # The only trustworthy case is when the domain itself is the brand, so
    # "paypal.com" is fine while "paypal-security.com" is an impostor.
    host_labels = [label for label in host.split('.') if label]
    path_labels = [label for label in re.split(r'[^a-z0-9]+', path.lower()) if label]

    def wears_brand(brand):
        # a label such as facebooklogin19 or paypal-security still counts
        for label in host_labels + path_labels:
            if label.startswith(brand):
                return True
        return False

    # A domain that the brand really owns.
    for brand, domains in BRAND_DOMAINS.items():
        if reg_domain in domains:
            brand_exact = 1
            break

    # A domain that wears the brand name but is not one of the brand's own.
    for brand in POPULAR_BRANDS:
        if reg_domain in BRAND_DOMAINS.get(brand, set()):
            continue  # the brand really owns this domain
        if wears_brand(brand):
            brand_impostor = 1
            break

    # A brand written out in the path (for example /paypal/login) while the
    # domain belongs to somebody else is a very common lure.
    brand_in_path_words = 0
    for brand in POPULAR_BRANDS:
        if brand in path_labels and reg_domain not in BRAND_DOMAINS.get(brand, set()):
            brand_in_path_words = 1
            break

    query_params = [p for p in query.split('&') if p]
    digits = sum(ch.isdigit() for ch in host)
    hyphens = host.count('-')

    # How old the domain is. A domain registered last week is almost always
    # an attack, while honest sites have been around for years. The answer
    # is not available for shared hosting platforms, so a separate flag says
    # whether the age was known at all.
    age = domain_age_days(host)
    age_known = 1 if age is not None else 0
    age_days = age if age is not None else -1

    # Is this address sitting on a shared hosting platform, and how many
    # subdomain labels were bolted onto it?
    shared_hosting = 1 if any(host == p or host.endswith('.' + p)
                              for p in SHARED_HOSTING) else 0
    sub_labels = labels[:-2] if len(labels) > 2 else []
    shared_sub_count = len(sub_labels) if shared_hosting else 0
    subdomain_entropy = round(shannon_entropy(''.join(sub_labels)), 4)

    # The label right in front of the domain (for example sp5ct12 in
    # sp5ct12-shop.pages.dev) is often the name of a project. Honest
    # projects get readable names, automated ones get strings like
    # x7q2k9z, and campaigns often drop a date in there.
    left_label = host_labels[0] if host_labels else ''
    left_segments = [p for p in re.split(r'[^a-z0-9]+', left_label.lower()) if p]
    left_digits = sum(ch.isdigit() for ch in left_label)
    date_pattern = re.compile(r'\d{1,2}[-.]\d{1,2}[-.]\d{2,4}')

    src = qr_source if qr_source in QR_SOURCES else 'none'

    features = {
        'url_length': len(expanded),
        'host_length': len(host),
        'path_length': len(path),
        'query_length': len(query),
        'num_subdomains': max(0, len(labels) - 2),
        'num_dots': host.count('.'),
        'tld_length': len(tld),
        'tld_is_suspicious': 1 if tld in SUSPICIOUS_TLDS else 0,
        'uses_https': 1 if expanded.lower().startswith('https://') else 0,
        'host_is_ip': 1 if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host) else 0,
        'has_at_symbol': 1 if '@' in expanded else 0,
        'has_punycode': 1 if 'xn--' in host else 0,
        'has_port': 1 if re.search(r':\d{2,5}(/|$|\?)', expanded) else 0,
        'has_double_slash': 1 if '//' in expanded.split('://', 1)[-1] else 0,
        'digit_ratio_in_host': round(_safe_div(digits, len(host)), 4),
        'hyphen_count_in_host': hyphens,
        'underscore_in_host': 1 if '_' in host else 0,
        'keyword_hits': keyword_hits,
        'credential_word_hits': credential_hits,
        'brand_exact_domain': brand_exact,
        'brand_impostor': brand_impostor,
        'brand_in_path_words': brand_in_path_words,
        'is_shortener': was_shortened,
        'path_depth': len([p for p in path.split('/') if p]),
        'query_param_count': len(query_params),
        'has_suspicious_file_ext': 1 if path.lower().endswith(SUSPICIOUS_EXTENSIONS) else 0,
        'host_entropy': round(shannon_entropy(host), 4),
        'all_digits_host': 1 if host and host.replace('.', '').isdigit() else 0,
        'starts_with_www': 1 if host.startswith('www.') else 0,
        'is_shared_hosting': shared_hosting,
        'shared_hosting_subdomain_count': shared_sub_count,
        'subdomain_entropy': subdomain_entropy,
        'left_label_word_ratio': round(word_ratio(left_label), 4),
        'left_label_digit_ratio': round(_safe_div(left_digits, len(left_label)), 4),
        'left_label_has_date': 1 if date_pattern.search(left_label) else 0,
        'left_label_segment_count': len(left_segments),
        'domain_age_known': age_known,
        'domain_age_log': round(math.log1p(max(age_days, 0)), 4) if age_known else -1.0,
        'domain_under_30_days': 1 if age_known and age_days < 30 else 0,
        'domain_under_180_days': 1 if age_known and age_days < 180 else 0,
        'domain_under_365_days': 1 if age_known and age_days < 365 else 0,
        'qr_source_code': 1 if src == 'qr_code' else 0,
        'qr_source_printed': 1 if src == 'printed' else 0,
        'qr_source_social': 1 if src == 'social_media' else 0,
        'qr_source_email': 1 if src == 'email' else 0,
        'qr_source_sms': 1 if src == 'sms' else 0,
    }
    return {name: features[name] for name in FEATURE_NAMES}
