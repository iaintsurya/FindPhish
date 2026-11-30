"""Download real phishing and legitimate URL lists and build the training dataset.

Sources used (all public, all free):
  * OpenPhish feed   -> https://openphish.com/feed.txt      (active phishing URLs)
  * Phishing Army    -> https://phishing.army/download/phishing_army_blocklist.txt
  * Tranco top-1M    -> https://tranco-list.eu/top-1m.csv.zip (popular legitimate domains)
  * Common Crawl     -> collected by src/fetch_legit_urls.py (real URLs, including
                        sites hosted on pages.dev, vercel.app, weebly.com and friends)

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
CRAWL_OUT = os.path.join(RAW, 'legit_commoncrawl.txt')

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


def load_phishing_database():
    """Phishing.Database active list.

    This list is much larger than Phishing Army and, importantly, it is full
    of pages hosted on shared platforms (pages.dev, vercel.app, weebly.com,
    github.io and friends). Modern campaigns hide there, so the model has to
    see plenty of them.
    """
    path = os.path.join(RAW, 'phishing_database_active.txt')
    if not os.path.exists(path):
        path = fetch('https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/'
                     'master/phishing-domains-ACTIVE.txt',
                     'phishing_database_active.txt')
    rows = []
    with open(path, encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip().lower()
            if not line or line.startswith('#'):
                continue
            rows.append(('http://' + line + '/', 'phishing_database'))
    return rows


def load_certpl():
    """CERT.PL list of domains that are serving phishing right now.

    This list is kept separately from the training feeds. Most of its entries
    are not in any of the lists used for training, which makes it a fair
    test of how the model handles attacks it has never seen.
    """
    path = fetch('https://hole.cert.pl/domains/domains.txt', 'certpl.txt')
    rows = []
    with open(path, encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip().lower()
            if line and not line.startswith('#'):
                rows.append(('http://' + line + '/', 'certpl'))
    return rows


def load_tranco():
    path = fetch('https://tranco-list.eu/top-1m.csv.zip', 'tranco.csv.zip')
    with zipfile.ZipFile(path) as z:
        name = z.namelist()[0]
        with z.open(name) as f:
            df = pd.read_csv(f, header=None, names=['rank', 'domain'])
    return [(d, 'tranco') for d in df['domain'] if isinstance(d, str)]


def load_crawl_legit():
    """Real URLs pulled from the Common Crawl index by fetch_legit_urls.py."""
    if not os.path.exists(CRAWL_OUT):
        print('no Common Crawl file found, run fetch_legit_urls.py first')
        return []
    with open(CRAWL_OUT, encoding='utf-8', errors='ignore') as f:
        return [(line.strip(), 'commoncrawl') for line in f if line.strip().startswith('http')]


SHARED_PLATFORMS = ('pages.dev', 'vercel.app', 'blogspot.com', 'netlify.app',
                     'workers.dev', 'web.app', 'firebaseapp.com', 'weebly.com',
                     'github.io', 'herokuapp.com', 'wixsite.com', 'square.site',
                     'glitch.me', 'azurewebsites.net', '000webhostapp.com',
                     'app.dev', 's3.amazonaws.com', 'cloudfront.net')


def on_shared_platform(url):
    host = url.split('/')[2].lower() if url.count('/') > 2 else ''
    return any(host.endswith(platform) for platform in SHARED_PLATFORMS)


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
    """Turn domains into full links, with paths and query strings.

    The phishing blocklists give bare domains, so the safe links get the
    same treatment. Without it the model learns that a missing path means
    phishing, which makes the reported score meaningless.
    """
    rows = []
    for domain in domains:
        scheme = rng.choice(['https', 'https', 'https', 'http'])
        path = rng.choice(COMMON_PATHS) if rng.random() < 0.7 else ''
        query = rng.choice(COMMON_QUERIES) if rng.random() < 0.5 else ''
        rows.append((f'{scheme}://{domain}{path}{query}', 'tranco'))
    return rows


def main(n_legit=9000, seed=42):
    rng = random.Random(seed)

    openphish = load_openphish()
    army = load_phishing_army()
    database = load_phishing_database()
    certpl = load_certpl()
    tranco = load_tranco()
    crawl_legit = load_crawl_legit()

    # Phishing seen live today is kept entirely aside as the fresh test set.
    seen = set()
    army_urls = []
    for url, src in army:
        if url not in seen:
            seen.add(url)
            army_urls.append((url, src))

    # The bigger database list adds the shared hosting pattern that the model
    # was missing. Cap it so one source does not swamp the others.
    rng.shuffle(database)
    database = database[:30000]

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
    phish_pool += [(add_path_and_query(url, rng), src) for url, src in database]
    rng.shuffle(phish_pool)

    # Modern campaigns hide on shared platforms such as pages.dev and
    # vercel.app. Those are only a small share of the blocklists, so they get
    # repeated a few times so the model learns to judge them on their own
    # merits instead of treating shared hosting as proof of phishing.
    shared = [item for item in phish_pool if on_shared_platform(item[0])]
    if shared:
        phish_pool = phish_pool + shared * 2
        rng.shuffle(phish_pool)

    # Modern campaigns hide on shared platforms such as pages.dev and
    # vercel.app. Those are only a small share of the blocklists, so they get
    # repeated a few times so the model learns to judge them on their own
    # merits instead of treating shared hosting as proof of phishing.
    def on_shared_hosting(url):
        host = url.split('/')[2].lower() if url.count('/') > 2 else ''
        return any(host.endswith(platform) for platform in
                   ('pages.dev', 'vercel.app', 'blogspot.com', 'netlify.app',
                    'workers.dev', 'web.app', 'firebaseapp.com', 'weebly.com',
                    'github.io', 'herokuapp.com', 'wixsite.com', 'square.site',
                    'glitch.me', 'azurewebsites.net', '000webhostapp.com',
                    'app.dev', 's3.amazonaws.com', 'cloudfront.net'))

    shared = [item for item in phish_pool if on_shared_hosting(item[0])]
    if shared:
        phish_pool = phish_pool + shared * 2
        rng.shuffle(phish_pool)

    # Keep the two classes the same size, so the model is not pushed towards
    # one of them just by how many examples there are.
    n = min(len(legit_pool), len(phish_pool))
    legit_pool = legit_pool[:n]
    phish_pool = phish_pool[:n]

    rows = [{'url': u, 'label': 0, 'source': s} for u, s in legit_pool]
    rows += [{'url': u, 'label': 1, 'source': s} for u, s in phish_pool]

    # Real URLs from Common Crawl go into training as well. These include
    # honest sites hosted on pages.dev, vercel.app, weebly.com and similar
    # platforms. Without them the model treats shared hosting as proof of
    # phishing and misses most modern campaigns.
    # Common Crawl gives real URLs from shared hosting platforms. Half of
    # them go into training and half are held back for the test set, so the
    # model sees honest pages on those platforms during learning and is
    # still tested on pages it has never seen.
    if crawl_legit:
        half = len(crawl_legit) // 2
        crawl_train = crawl_legit[:half]
        crawl_shared = [item for item in crawl_train if on_shared_platform(item[0])]
        if crawl_shared:
            crawl_train = crawl_train + crawl_shared * 2
        rows += [{'url': u, 'label': 0, 'source': s} for u, s in crawl_train]

    rng.shuffle(rows)

    fresh_rows = []
    fresh_legit = build_legit(fresh_legit_domains, rng)
    fresh_phish = [(add_path_and_query(url, rng), src) for url, src in openphish]
    fresh_rows += [{'url': u, 'label': 0, 'source': 'tranco_fresh'} for u, s in fresh_legit]
    fresh_rows += [{'url': u, 'label': 0, 'source': 'commoncrawl_fresh'}
                   for u, s in crawl_legit[len(crawl_legit) // 2:]]
    fresh_rows += [{'url': u, 'label': 1, 'source': s} for u, s in fresh_phish]

    # CERT.PL entries are the fairest test of all: they are mostly absent
    # from the training lists, so they show how the model handles attacks
    # that were not part of what it learned.
    training_hosts = {url.split('/')[2].lower()
                      for url, _ in army + database + openphish}
    certpl_only = [(url, src) for url, src in certpl
                   if url.split('/')[2].lower() not in training_hosts]
    rng.shuffle(certpl_only)
    certpl_only = certpl_only[:4000]
    fresh_rows += [{'url': u, 'label': 1, 'source': 'certpl_fresh'}
                   for u, s in certpl_only]
    rng.shuffle(fresh_rows)

    os.makedirs(os.path.dirname(TRAIN_OUT), exist_ok=True)
    train_df = pd.DataFrame(rows)
    fresh_df = pd.DataFrame(fresh_rows)
    train_df.to_csv(TRAIN_OUT, index=False)
    fresh_df.to_csv(FRESH_OUT, index=False)

    print(f'\nwrote {TRAIN_OUT}')
    print(train_df.groupby(['label', 'source']).size().to_string())
    print('\nclass balance:')
    print(train_df['label'].value_counts().to_string())
    print(f'\nwrote {FRESH_OUT}')
    print(fresh_df.groupby(['label', 'source']).size().to_string())


if __name__ == '__main__':
    main()
