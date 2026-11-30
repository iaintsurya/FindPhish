"""Temporary probe: look for independent phishing feeds to use as a live check."""
import urllib.request

FEEDS = {
    'treasury': 'https://phishing.treasury.gov/download/known_phishtank.csv',
    'phishtank_online': 'http://data.phishtank.com/data/online-valid.csv',
    'openphish_alt': 'https://openphish.com/feed-1.txt',
    'certpl': 'https://hole.cert.pl/domains/domains.txt',
    'openphish_comm': 'https://openphish.com/feed.txt',
    'spamhaus_dbl': 'https://www.spamhaus.org/spam_assassin/dbl/domains.csv',
    'urlhaus_host': 'https://urlhaus.abuse.ch/downloads/csv_recent/',
    'openphish_collab': 'https://openphish.com/feed-0.txt',
}

HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; FindPhish research project)'}

for name, url in FEEDS.items():
    try:
        request = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(request, timeout=20) as response:
            body = response.read(600)
            print(f'{name:20s} OK {response.status} first: {body[:120]!r}')
    except Exception as error:
        print(f'{name:20s} ERR {type(error).__name__}: {str(error)[:80]}')
