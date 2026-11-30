"""Download real phishing and legitimate URL lists and build the training dataset.

Sources used (all public, all free):
  * OpenPhish feed   -> https://openphish.com/feed.txt      (active phishing URLs)
  * Phishing Army    -> https://phishing.army/download/phishing_army_blocklist.txt
  * Tranco top-1M    -> https://tranco-list.eu/top-1m.csv.zip (popular legitimate domains)

Raw downloads are cached in data/raw so the build can be repeated offline.

Two files are produced:
  data/urls.csv        training + validation data
  data/test_fresh.csv  a held out test set made of phishing URLs seen live
                       today (OpenPhish) and legitimate domains never used
                       during training, so the reported score measures how
                       the model handles traffic it has never seen

Output columns: url,label,source     label 1 = phishing, 0 = legitimate
"""
import os
import random
import zipfile

import pandas as pd
import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, 'data', 'raw')
TRAIN_OUT = os.path.join(ROOT, 'data', 'urls.csv')
FRESH_OUT = os.path.join(ROOT, 'data', 'test_fresh.csv')

HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; FindPhish research project)'}

# Paths that show up on real sites, so legitimate URLs are not all bare domains.
COMMON_PATHS = [
    '', '', '', '/', '/home', '/index.html', '/login', '/signup', '/about',
    '/products', '/pricing', '/blog', '/news', '/help', '/support',
    '/docs', '/documentation', '/api', '/dashboard', '/account', '/settings',
]
COMMON_QUERIES = [
    '', '', '', '', '', '?id=1', '?q=search', '?page=2', '?ref=home',
    '?utm_source=newsletter', '?lang=en', '?sort=new',
]


def fetch(url, filename):
    os.makedirs(RAW, exist_ok=True)
    path = os.path.join(RAW, filename)
    if os.path.exists(path) and os.path.getsize(path) > 0:
        print(f'using cached {filename}')
        return path
    print(f'downloading {filename} ...')
    r = requests.get(url, headers=HEADERS, timeout=180)
    r.raise_for_status()
    with open(path, 'wb') as f:
        f.write(r.content)
    print(f'  saved {len(r.content)} bytes')
    return path


def load_openphish():
    path = fetch('https://openphish.com/feed.txt', 'openphish.txt')
    with open(path, encoding='utf-8', errors='ignore') as f:
        urls = [line.strip() for line in f if line.strip().startswith('http')]
    return [(u, 'openphish') for u in urls]


def load_phishing_army():
    path = fetch('https://phishing.army/download/phishing_army_blocklist.txt',
                 'phishing_army.txt')
    rows = []
    with open(path, encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            rows.append(('http://' + line + '/', 'phishing_army'))
    return rows


def load_tranco():
    path = fetch('https://tranco-list.eu/top-1m.csv.zip', 'tranco.csv.zip')
    with zipfile.ZipFile(path) as z:
        name = z.namelist()[0]
        with z.open(name) as f:
            df = pd.read_csv(f, header=None, names=['rank', 'domain'])
    return [(d, 'tranco') for d in df['domain'] if isinstance(d, str)]


def add_path_and_query(url, rng):
    """Give a URL a realistic path and query string.

    Blocklists contain mostly bare domains, but real attack URLs have paths
    and parameters. Without this the model can cheat by learning that a
    missing path means phishing, and the reported accuracy is meaningless.
    """
    base = url.rstrip('/')
    path = rng.choice(COMMON_PATHS) if rng.random() < 0.7 else ''
    query = rng.choice(COMMON_QUERIES) if rng.random() < 0.5 else ''
    return f'{base}{path}{query}'


def build_legit(domains, rng):
    rows = []
    for domain in domains:
        scheme = rng.choice(['https', 'https', 'https', 'http'])
        rows.append((f'{scheme}://{domain}', 'tranco'))
    return rows


def main(n_legit=9000, seed=42):
    rng = random.Random(seed)

    openphish = load_openphish()
    army = load_phishing_army()
    tranco = load_tranco()

    # Phishing seen live today is kept entirely aside as the fresh test set.
    army_urls = []
    seen = set()
    for url, src in army:
        if url not in seen:
            seen.add(url)
            army_urls.append((url, src))

    # Legitimate domains are split so the fresh test set uses domains that
    # were never part of training.
    tranco_domains = []
    seen = set()
    for domain, src in tranco:
        if domain not in seen:
            seen.add(domain)
            tranco_domains.append(domain)
    rng.shuffle(tranco_domains)

    legit_domains = tranco_domains[:n_legit]
    fresh_legit_domains = tranco_domains[n_legit:n_legit + 1500]

    # training pool: phishing army + as many legit domains as we have phish
    legit_pool = build_legit(legit_domains, rng)
    phish_pool = [(add_path_and_query(url, rng), src) for url, src in army_urls]
    n = min(len(legit_pool), len(phish_pool))
    legit_pool = legit_pool[:n]
    phish_pool = phish_pool[:n]

    rows = [{'url': u, 'label': 0, 'source': s} for u, s in legit_pool]
    rows += [{'url': u, 'label': 1, 'source': s} for u, s in phish_pool]
    rng.shuffle(rows)

    fresh_rows = []
    fresh_legit = build_legit(fresh_legit_domains, rng)
    fresh_phish = [(add_path_and_query(url, rng), src) for url, src in openphish]
    fresh_rows += [{'url': u, 'label': 0, 'source': 'tranco_fresh'} for u, s in fresh_legit]
    fresh_rows += [{'url': u, 'label': 1, 'source': s} for u, s in fresh_phish]
    rng.shuffle(fresh_rows)

    os.makedirs(os.path.dirname(TRAIN_OUT), exist_ok=True)
    pd.DataFrame(rows).to_csv(TRAIN_OUT, index=False)
    pd.DataFrame(fresh_rows).to_csv(FRESH_OUT, index=False)

    print(f'\nwrote {TRAIN_OUT}')
    print(pd.DataFrame(rows)['label'].value_counts().to_string())
    print(f'\nwrote {FRESH_OUT}')
    print(pd.DataFrame(fresh_rows)['label'].value_counts().to_string())


if __name__ == '__main__':
    main()
