"""Live reputation check for a domain.

The model in this project reads the text of a link. That is fast and works
offline, but it cannot recognise a domain that is already known to be
serving phishing. This module adds that second stage by checking the domain
against a list of phishing domains that CERT.PL keeps up to date.

The list is downloaded once and cached in data/raw, so checking a link stays
fast and does not hammer anyone's server.

Use it directly:
    python src/live_check.py example.com
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from findphish.core.features import get_host, registrable_domain  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, 'data', 'raw')
LIST_PATH = os.path.join(RAW, 'certpl.txt')
OPENPHISH_PATH = os.path.join(RAW, 'openphish.txt')

# Two independent feeds. CERT.PL lists domains that are serving phishing now,
# and OpenPhish lists the exact addresses that are live. They barely share
# any domain, which is exactly why both are useful.
SOURCES = [
    ('certpl', 'https://hole.cert.pl/domains/domains.txt', LIST_PATH),
    ('openphish', 'https://openphish.com/feed.txt', OPENPHISH_PATH),
]

# How long a cached list is trusted before it is refreshed, in seconds.
MAX_AGE = 6 * 60 * 60

_known = None


def list_is_fresh(path=None):
    path = path or LIST_PATH
    if not os.path.exists(path):
        return False
    age = os.path.getmtime(path)
    import time
    return (time.time() - age) < MAX_AGE


def download_list(force=False):
    """Download the phishing domain lists and cache them locally."""
    import requests

    os.makedirs(RAW, exist_ok=True)
    headers = {'User-Agent': 'Mozilla/5.0 (compatible; FindPhish research project)'}
    for _name, url, path in SOURCES:
        if not force and list_is_fresh(path):
            continue
        try:
            response = requests.get(url, headers=headers, timeout=180)
            response.raise_for_status()
            with open(path, 'wb') as handle:
                handle.write(response.content)
        except Exception:
            # offline, or the site is down: keep using the cached copy
            continue
    return LIST_PATH


def load_known_domains(refresh=False):
    """Return the set of domains that are known to be serving phishing."""
    global _known
    if _known is not None and not refresh:
        return _known

    if refresh or not list_is_fresh():
        try:
            download_list(force=refresh)
        except Exception:
            # offline, or the site is down: use whatever we already have
            if not os.path.exists(LIST_PATH):
                return set()

    domains = set()
    for _name, _url, path in SOURCES:
        if not os.path.exists(path):
            continue
        with open(path, encoding='utf-8', errors='ignore') as handle:
            for line in handle:
                line = line.strip().lower()
                if not line or line.startswith('#'):
                    continue
                if line.startswith('http://') or line.startswith('https://'):
                    # a full address, take the host out of it
                    line = line.split('/')[2].split('?')[0].split('#')[0]
                if line:
                    domains.add(line)
    _known = domains
    return domains


def check_domain(domain, refresh=False):
    """Look a domain up in the live list.

    Both the full host and the registrable domain are checked, because a
    phishing page at secure.example.com is caught by the parent domain while
    a whole domain that is bad is caught by itself.
    """
    domain = (domain or '').strip().lower()
    if not domain:
        return {'listed': False, 'reason': 'no domain given', 'checked': []}

    known = load_known_domains(refresh=refresh)
    checked = [domain]
    parent = registrable_domain(domain)
    if parent and parent not in checked:
        checked.append(parent)

    for candidate in checked:
        if candidate in known:
            return {'listed': True,
                    'reason': f'{candidate} is on a live phishing list',
                    'checked': checked, 'list_size': len(known)}
    return {'listed': False, 'reason': 'not on any live phishing list',
            'checked': checked, 'list_size': len(known)}


def check_url(url, refresh=False):
    """Look up the domain behind a link."""
    return check_domain(get_host(url), refresh=refresh)


def main():
    args = sys.argv[1:]
    refresh = '--refresh' in args
    targets = [a for a in args if not a.startswith('--')]
    if not targets:
        print('usage: python src/live_check.py <domain or link> [--refresh]')
        return

    for target in targets:
        if '://' in target:
            result = check_url(target, refresh=refresh)
        else:
            result = check_domain(target, refresh=refresh)
        status = 'LISTED AS PHISHING' if result['listed'] else 'not listed'
        print(f'{target:50s} {status}')
        print(f'    {result["reason"]}')


if __name__ == '__main__':
    main()
