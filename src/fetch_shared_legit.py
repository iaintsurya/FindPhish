"""Collect real, honest links that live on shared hosting platforms.

This is the missing half of the training data. The phishing lists are full
of pages.dev, vercel.app and blogspot.com, because that is where modern
campaigns go. If the training set only ever sees bad links on those
platforms, the model learns the easiest thing it can, which is that shared
hosting means phishing, and then it misses every real campaign.

So the honest side is collected from urlscan.io, which keeps a public
record of the pages people have looked at. Every host that appears on a
phishing list is thrown away, so what is left are ordinary sites that
happen to be hosted in the same place as the attacks.

Run from the project root:
    python src/fetch_shared_legit.py
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = os.path.join(ROOT, 'data', 'raw')
OUT = os.path.join(RAW, 'legit_shared.txt')

# The shared platforms where modern campaigns hide.
PLATFORMS = (
    'vercel.app', 'pages.dev', 'blogspot.com', 'netlify.app', 'workers.dev',
    'web.app', 'firebaseapp.com', 'weebly.com', 'github.io', 'herokuapp.com',
    'wixsite.com', 'square.site', 'glitch.me', 'azurewebsites.net',
    '000webhostapp.com', 'app.dev', 'myshopify.com', 'wordpress.com',
    'tumblr.com', 'sites.google.com', 'notion.site', 'carrd.co', 'bio.link',
    'linktr.ee', 'beacons.ai', 'cloudfront.net', 's3.amazonaws.com',
)

SEARCH = 'https://urlscan.io/api/v1/search/'
USER_AGENT = 'Mozilla/5.0 (compatible; FindPhish research project)'

# How many results to ask for on each platform.
PER_PLATFORM = 300

# How long to wait for the service.
TIMEOUT = 60


def host_of(url):
    """The host name of a link."""
    without_scheme = url.split('://', 1)[-1]
    return without_scheme.split('/')[0].split('?')[0].split('#')[0].lower()


def known_bad_hosts():
    """Every host that appears on a phishing list we have."""
    bad = set()
    for name in ('phishing_army.txt', 'phishing_database_active.txt',
                 'certpl.txt', 'openphish.txt'):
        path = os.path.join(RAW, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding='utf-8', errors='ignore') as handle:
            for line in handle:
                line = line.strip().lower()
                if not line or line.startswith('#'):
                    continue
                if line.startswith('http://') or line.startswith('https://'):
                    line = line.split('/')[2].split('?')[0].split('#')[0]
                if line:
                    bad.add(line)
    return bad


def search_platform(platform, size=PER_PLATFORM):
    """Ask urlscan.io for the pages it has seen on a platform."""
    query = urllib.parse.urlencode({'q': f'domain:{platform}', 'size': size})
    request = urllib.request.Request(SEARCH + '?' + query,
                                     headers={'User-Agent': USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            body = response.read(8 * 1024 * 1024).decode('utf-8', 'ignore')
    except (urllib.error.URLError, OSError, ValueError) as error:
        print(f'  {platform}: the search could not be reached ({error})')
        return []

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        print(f'  {platform}: the answer was not readable')
        return []

    urls = []
    for item in payload.get('results', []):
        page = item.get('page') or {}
        url = page.get('url')
        if not url or not url.startswith(('http://', 'https://')):
            continue
        urls.append(url)
    return urls


def main(platforms=None, per_platform=PER_PLATFORM):
    os.makedirs(RAW, exist_ok=True)
    bad = known_bad_hosts()
    print(f'{len(bad)} hosts are on the phishing lists and will be left out')

    targets = platforms or PLATFORMS
    found = []
    for platform in targets:
        urls = search_platform(platform, per_platform)
        kept = []
        for url in urls:
            host = host_of(url)
            if host in bad:
                continue
            # only the platform itself, not a site that merely mentions it
            if not (host == platform or host.endswith('.' + platform)):
                continue
            kept.append(url)
        found.extend(kept)
        print(f'  {platform}: {len(urls)} found, {len(kept)} kept')
        time.sleep(1)

    # the same link should not appear twice
    unique = sorted(set(found))
    with open(OUT, 'w', encoding='utf-8') as handle:
        for url in unique:
            handle.write(url + '\n')
    print(f'\nwrote {len(unique)} honest shared hosted links to {OUT}')


if __name__ == '__main__':
    limit = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else None
    main(per_platform=limit or PER_PLATFORM)
